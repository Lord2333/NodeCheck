import {
  WORKER_DOH_ZERO_CREDITS_NOTE,
  type CfPlan,
  type DualStackPolicy,
  type Ipv6Mode,
  type ProbeGroup,
  type ProviderType,
} from '@nodecheck/shared';
import {
  Activity,
  Cpu,
  Download,
  Edit2,
  Globe,
  KeyRound,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  Server,
  Shield,
  Trash2,
  Upload,
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { SystemUpdateCard } from '../components/SystemUpdateCard';
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  Input,
  Modal,
  Select,
  Switch,
} from '../components/ui/primitives';
import {
  api,
  ApiClientError,
  type CfAccessSettingsDoc,
  type CostModelSettingsDoc,
  type ProbeCatalogCacheItem,
  type ProviderAccountItem,
  type RuntimeSettingsDoc,
  type SelfHostedAgentItem,
  type SystemUpdateCheckData,
} from '../lib/api';
import { SETTINGS_SUB_ITEMS, type SettingsSection } from '../lib/settings-sections';
import {
  COMMON_TIMEZONES,
  formatDateTime,
  PROBE_GROUP_LABELS,
  PROVIDER_TYPE_LABELS,
} from '../lib/utils';

export { SETTINGS_SUB_ITEMS, type SettingsSection };

export interface SettingsPageProps {
  section?: SettingsSection;
  onPasswordChanged: () => void;
  updateInfo?: SystemUpdateCheckData | null;
  updateLoading?: boolean;
  skipInitialUpdateFetch?: boolean;
  onUpdateInfoChange?: (info: SystemUpdateCheckData) => void;
}

const PROVIDER_TYPES: readonly ProviderType[] = [
  'globalping',
  'self_hosted',
  'bt_probe',
  'tcptest',
];

const PROBE_GROUPS: readonly ProbeGroup[] = ['cn_ct', 'cn_cu', 'cn_cm', 'overseas', 'other'];

const BT_NODE_ID_RE = /^-?[1-9]\d*$/;

function extractStringArrayField(
  config: Record<string, unknown> | undefined,
  field: string,
): string[] {
  const raw = config?.[field];
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    const str =
      typeof item === 'number' && Number.isSafeInteger(item)
        ? String(item)
        : typeof item === 'string'
          ? item.trim()
          : '';
    if (str && !seen.has(str)) {
      seen.add(str);
      out.push(str);
    }
  }
  return out;
}

function extractSelectedNodeIds(config: Record<string, unknown> | undefined): string[] {
  return extractStringArrayField(config, 'selectedNodeIds');
}

function extractIpv6Mode(config: Record<string, unknown> | undefined): Ipv6Mode {
  const raw = config?.ipv6Mode;
  if (raw === 'literal_pass_through' || raw === 'native_param' || raw === 'disabled') {
    return raw;
  }
  return 'disabled';
}

function parseGlobalAuxPortsInput(raw: string): { ports: number[]; error: string | null } {
  const trimmed = raw.trim();
  if (!trimmed) return { ports: [], error: null };
  const out: number[] = [];
  const seen = new Set<number>();
  for (const token of trimmed.split(/[,，\s]+/)) {
    const clean = token.trim();
    if (!clean) continue;
    if (!/^\d{1,5}$/.test(clean)) {
      return { ports: [], error: `全局辅助诊断端口「${clean}」无效，应为 1–65535 整数。` };
    }
    const port = Number.parseInt(clean, 10);
    if (port < 1 || port > 65535) {
      return { ports: [], error: `全局辅助诊断端口「${clean}」超出 1–65535 范围。` };
    }
    if (!seen.has(port)) {
      seen.add(port);
      out.push(port);
    }
  }
  if (out.length > 10) {
    return { ports: [], error: '全局辅助诊断端口最多填写 10 个。' };
  }
  return { ports: out, error: null };
}

function parseManualNodeIds(raw: string): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const token of raw.split(/[,，\s]+/)) {
    const trimmed = token.trim();
    if (!trimmed) continue;
    const cleaned = trimmed.toLowerCase().startsWith('bt:') ? trimmed.slice(3).trim() : trimmed;
    if (cleaned && !seen.has(cleaned)) {
      seen.add(cleaned);
      out.push(cleaned);
    }
  }
  return out;
}

const DEFAULT_PROV_FORM = {
  providerType: 'globalping' as ProviderType,
  name: '',
  priority: '100',
  credentialSecret: '',
  baseUrl: '',
  dailyBudgetCredits: '',
  enabled: true,
  selectedNodeIds: [] as string[],
  manualNodeIdsText: '',
  ipv6Mode: 'disabled' as Ipv6Mode,
  ipv6SupportedProbeCodesText: '',
};

const DEFAULT_AGENT_FORM = {
  name: '',
  baseUrl: '',
  secret: '',
  country: 'CN',
  region: '',
  isp: '',
  probeGroup: 'cn_ct' as ProbeGroup,
  supportsIpv6: false,
  supportsIcmp: true,
  supportsCustomSniTls: true,
  enabled: true,
};

export function SettingsPage({
  section = 'providers',
  onPasswordChanged,
  updateInfo = null,
  updateLoading = false,
  skipInitialUpdateFetch = false,
  onUpdateInfoChange,
}: SettingsPageProps) {
  const [runtime, setRuntime] = useState<RuntimeSettingsDoc | null>(null);
  const [costModel, setCostModel] = useState<CostModelSettingsDoc | null>(null);
  const [cfAccess, setCfAccess] = useState<CfAccessSettingsDoc | null>(null);
  const [cfAccessEmailsText, setCfAccessEmailsText] = useState('');
  const [globalAuxPortsText, setGlobalAuxPortsText] = useState('');
  const [mustChangePwd, setMustChangePwd] = useState(false);

  const [providers, setProviders] = useState<ProviderAccountItem[]>([]);
  const [agentsByProvider, setAgentsByProvider] = useState<Record<string, SelfHostedAgentItem[]>>(
    {},
  );
  const [savingSettings, setSavingSettings] = useState(false);
  const [busyProviderId, setBusyProviderId] = useState<string | null>(null);
  const [busyAgentId, setBusyAgentId] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ tone: 'success' | 'danger' | 'info'; text: string } | null>(
    null,
  );

  // Provider create/edit modal
  const [provModalOpen, setProvModalOpen] = useState(false);
  const [editingProvider, setEditingProvider] = useState<ProviderAccountItem | null>(null);
  const [provModalError, setProvModalError] = useState<string | null>(null);
  const [savingProv, setSavingProv] = useState(false);
  const [provForm, setProvForm] = useState(DEFAULT_PROV_FORM);
  const [btProbes, setBtProbes] = useState<ProbeCatalogCacheItem[]>([]);
  const [btProbesLoading, setBtProbesLoading] = useState(false);
  const [btProbesSyncing, setBtProbesSyncing] = useState(false);
  const [btProbeSearch, setBtProbeSearch] = useState('');
  const [btProbeGroupFilter, setBtProbeGroupFilter] = useState<'all' | ProbeGroup>('all');
  const btProbesReqRef = useRef(0);

  // Self-hosted agent create/edit modal
  const [agentModalProviderId, setAgentModalProviderId] = useState<string | null>(null);
  const [editingAgent, setEditingAgent] = useState<SelfHostedAgentItem | null>(null);
  const [agentModalError, setAgentModalError] = useState<string | null>(null);
  const [savingAgent, setSavingAgent] = useState(false);
  const [agentForm, setAgentForm] = useState(DEFAULT_AGENT_FORM);

  // Password change form
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [changingPwd, setChangingPwd] = useState(false);

  // Backup import ref
  const backupFileRef = useRef<HTMLInputElement | null>(null);

  const loadAll = useCallback(async () => {
    try {
      const [settingsRes, providersRes] = await Promise.all([
        api.settings.get(),
        api.providers.list(),
      ]);
      setRuntime(settingsRes.runtime);
      setCostModel(settingsRes.cost_model);
      setCfAccess(settingsRes.cf_access);
      setCfAccessEmailsText(settingsRes.cf_access.allowedEmails.join(', '));
      setGlobalAuxPortsText((settingsRes.runtime.globalAuxDiagnosticPorts ?? []).join(', '));
      setMustChangePwd(settingsRes.auth.mustChangePassword);
      setProviders(providersRes.items);

      const selfHostedProviders = providersRes.items.filter((p) => p.providerType === 'self_hosted');
      const agentEntries = await Promise.all(
        selfHostedProviders.map(async (p) => {
          const res = await api.providers.listAgents(p.id);
          return [p.id, res.items] as const;
        }),
      );
      setAgentsByProvider(Object.fromEntries(agentEntries));
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '加载系统设置失败',
      });
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  useEffect(() => {
    setNotice(null);
  }, [section]);

  const handleSaveSettings = async (scope: 'runtime' | 'ipv6' | 'security' = 'runtime') => {
    if (!runtime || !costModel || !cfAccess) return;
    const parsedAux = parseGlobalAuxPortsInput(globalAuxPortsText);
    if (parsedAux.error) {
      setNotice({ tone: 'danger', text: parsedAux.error });
      return;
    }
    setSavingSettings(true);
    setNotice(null);
    const parsedAllowedEmails = cfAccessEmailsText
      .split(/[,，\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const nextCfAccess: CfAccessSettingsDoc = {
      ...cfAccess,
      allowedEmails: parsedAllowedEmails,
    };
    const nextRuntime: RuntimeSettingsDoc =
      runtime.globalAuxDiagnosticPorts !== undefined || parsedAux.ports.length > 0
        ? { ...runtime, globalAuxDiagnosticPorts: parsedAux.ports }
        : runtime;
    try {
      const updated = await api.settings.patch({
        runtime: nextRuntime,
        cost_model: costModel,
        cf_access: nextCfAccess,
      });
      setRuntime(updated.runtime);
      setCostModel(updated.cost_model);
      setCfAccess(updated.cf_access);
      setCfAccessEmailsText(updated.cf_access.allowedEmails.join(', '));
      setGlobalAuxPortsText((updated.runtime.globalAuxDiagnosticPorts ?? []).join(', '));
      const successText =
        scope === 'ipv6'
          ? 'IPv6 双栈策略与诊断参数已保存。'
          : scope === 'security'
            ? 'Cloudflare Access 访问控制配置已保存。'
            : '全局运行参数、配额模型与数据保留期限已保存。';
      setNotice({ tone: 'success', text: successText });
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '保存设置失败',
      });
    } finally {
      setSavingSettings(false);
    }
  };

  // Provider CRUD & Actions
  const loadBtProbes = useCallback(async (providerId: string) => {
    const reqId = ++btProbesReqRef.current;
    setBtProbesLoading(true);
    try {
      const res = await api.providers.listProbes(providerId);
      if (btProbesReqRef.current === reqId) {
        setBtProbes(Array.isArray(res?.items) ? res.items : []);
      }
    } catch (err) {
      if (btProbesReqRef.current === reqId) {
        setBtProbes([]);
        setProvModalError(
          err instanceof ApiClientError ? err.message : '加载宝塔探针节点目录失败',
        );
      }
    } finally {
      if (btProbesReqRef.current === reqId) {
        setBtProbesLoading(false);
      }
    }
  }, []);

  const handleSyncBtProbesInModal = async () => {
    if (!editingProvider || editingProvider.providerType !== 'bt_probe') return;
    setBtProbesSyncing(true);
    setProvModalError(null);
    try {
      await api.providers.syncProbes(editingProvider.id);
      await loadBtProbes(editingProvider.id);
    } catch (err) {
      setProvModalError(
        err instanceof ApiClientError ? err.message : '同步宝塔探针节点目录失败',
      );
    } finally {
      setBtProbesSyncing(false);
    }
  };

  const toggleBtNodeId = (nodeId: string) => {
    setProvForm((f) => {
      const exists = f.selectedNodeIds.includes(nodeId);
      return {
        ...f,
        selectedNodeIds: exists
          ? f.selectedNodeIds.filter((id) => id !== nodeId)
          : [...f.selectedNodeIds, nodeId],
      };
    });
  };

  const handleAddManualBtNodeIds = () => {
    const parsed = parseManualNodeIds(provForm.manualNodeIdsText);
    if (parsed.length === 0) return;
    const invalid = parsed.find((id) => !BT_NODE_ID_RE.test(id));
    if (invalid) {
      setProvModalError(`节点 ID「${invalid}」格式无效，应为非零整数（如 1、101805 或 -840）。`);
      return;
    }
    setProvModalError(null);
    setProvForm((f) => ({
      ...f,
      selectedNodeIds: Array.from(new Set([...f.selectedNodeIds, ...parsed])),
      manualNodeIdsText: '',
    }));
  };

  const btProbeMap = useMemo(
    () => new Map(btProbes.map((p) => [p.probeCode, p])),
    [btProbes],
  );

  const filteredBtProbes = useMemo(() => {
    const keyword = btProbeSearch.trim().toLowerCase();
    return btProbes.filter((p) => {
      if (btProbeGroupFilter !== 'all' && p.probeGroup !== btProbeGroupFilter) {
        return false;
      }
      if (!keyword) return true;
      const hay = `${p.displayName} ${p.probeCode} ${p.region ?? ''} ${p.isp ?? ''} ${p.country ?? ''}`.toLowerCase();
      return hay.includes(keyword);
    });
  }, [btProbes, btProbeGroupFilter, btProbeSearch]);

  const openCreateProvider = () => {
    btProbesReqRef.current += 1;
    setEditingProvider(null);
    setProvForm(DEFAULT_PROV_FORM);
    setBtProbes([]);
    setBtProbesLoading(false);
    setBtProbeSearch('');
    setBtProbeGroupFilter('all');
    setProvModalError(null);
    setProvModalOpen(true);
  };

  const openEditProvider = (prov: ProviderAccountItem) => {
    btProbesReqRef.current += 1;
    const safeBaseUrl =
      typeof prov.config.baseUrl === 'string' && !prov.config.baseUrl.includes('****')
        ? prov.config.baseUrl
        : '';
    const selectedNodeIds =
      prov.providerType === 'bt_probe' ? extractSelectedNodeIds(prov.config) : [];
    const ipv6Mode =
      prov.providerType === 'bt_probe' || prov.providerType === 'tcptest'
        ? extractIpv6Mode(prov.config)
        : 'disabled';
    const ipv6SupportedProbeCodes =
      prov.providerType === 'bt_probe' || prov.providerType === 'tcptest'
        ? extractStringArrayField(prov.config, 'ipv6SupportedProbeCodes')
        : [];
    setEditingProvider(prov);
    setProvForm({
      providerType: prov.providerType,
      name: prov.name,
      priority: String(prov.priority),
      credentialSecret: '',
      baseUrl: safeBaseUrl,
      dailyBudgetCredits: prov.dailyBudgetCredits !== null ? String(prov.dailyBudgetCredits) : '',
      enabled: prov.enabled,
      selectedNodeIds,
      manualNodeIdsText: '',
      ipv6Mode,
      ipv6SupportedProbeCodesText: ipv6SupportedProbeCodes.join(', '),
    });
    setBtProbes([]);
    setBtProbeSearch('');
    setBtProbeGroupFilter('all');
    setProvModalError(null);
    setProvModalOpen(true);
    if (prov.providerType === 'bt_probe') {
      void loadBtProbes(prov.id);
    }
  };

  const handleSaveProvider = async () => {
    if (!provForm.name.trim()) {
      setProvModalError('请填写供应商名称。');
      return;
    }
    const dailyBudgetRaw = provForm.dailyBudgetCredits.trim();
    const dailyBudget = dailyBudgetRaw ? Number.parseInt(dailyBudgetRaw, 10) : null;
    if (dailyBudgetRaw && (!Number.isFinite(dailyBudget) || (dailyBudget ?? -1) < 0)) {
      setProvModalError('日预算上限必须是非负整数。');
      return;
    }

    const effectiveProviderType = editingProvider?.providerType ?? provForm.providerType;
    let finalSelectedNodeIds: string[] = [];
    if (effectiveProviderType === 'bt_probe') {
      const manualParsed = parseManualNodeIds(provForm.manualNodeIdsText);
      const mergedIds = Array.from(new Set([...provForm.selectedNodeIds, ...manualParsed]));
      const invalidId = mergedIds.find((id) => !BT_NODE_ID_RE.test(id));
      if (invalidId) {
        setProvModalError(`节点 ID「${invalidId}」格式无效，应为非零整数（如 1、101805 或 -840）。`);
        return;
      }
      finalSelectedNodeIds = mergedIds;
    }

    let finalIpv6ProbeCodes: string[] = [];
    if (effectiveProviderType === 'bt_probe' || effectiveProviderType === 'tcptest') {
      const parsedCodes = parseManualNodeIds(provForm.ipv6SupportedProbeCodesText);
      if (effectiveProviderType === 'bt_probe') {
        const invalidCode = parsedCodes.find((id) => !BT_NODE_ID_RE.test(id));
        if (invalidCode) {
          setProvModalError(
            `IPv6 探针节点 ID「${invalidCode}」格式无效，应为非零整数（如 1、101805 或 -840）。`,
          );
          return;
        }
      }
      finalIpv6ProbeCodes = parsedCodes;
    }

    setSavingProv(true);
    setProvModalError(null);
    setNotice(null);
    try {
      const secretTrimmed = provForm.credentialSecret.trim();
      const priorityNum = Number.parseInt(provForm.priority, 10) || 100;

      if (editingProvider) {
        const patch: Record<string, unknown> = {
          name: provForm.name.trim(),
          priority: priorityNum,
          enabled: provForm.enabled,
        };
        if (editingProvider.providerType !== 'self_hosted') {
          patch.dailyBudgetCredits = dailyBudget;
          if (secretTrimmed) {
            patch.credentials =
              editingProvider.providerType === 'globalping'
                ? { token: secretTrimmed }
                : { apiKey: secretTrimmed };
          }
          const configPatch: Record<string, unknown> = {};
          const rawPrevBaseUrl =
            typeof editingProvider.config.baseUrl === 'string'
              ? editingProvider.config.baseUrl
              : '';
          const hadMaskedBaseUrl = rawPrevBaseUrl.includes('****');
          const prevBaseUrl = hadMaskedBaseUrl ? '' : rawPrevBaseUrl;
          const nextBaseUrl = provForm.baseUrl.trim();
          if (hadMaskedBaseUrl) {
            if (nextBaseUrl.length > 0) {
              configPatch.baseUrl = nextBaseUrl;
            }
          } else if (nextBaseUrl !== prevBaseUrl) {
            configPatch.baseUrl = nextBaseUrl.length > 0 ? nextBaseUrl : null;
          }
          if (editingProvider.providerType === 'bt_probe') {
            const prevSelected = extractSelectedNodeIds(editingProvider.config);
            const selectionChanged =
              prevSelected.length !== finalSelectedNodeIds.length ||
              prevSelected.some((id, idx) => id !== finalSelectedNodeIds[idx]);
            if (selectionChanged) {
              configPatch.selectedNodeIds = finalSelectedNodeIds;
            }
          }
          if (
            editingProvider.providerType === 'bt_probe' ||
            editingProvider.providerType === 'tcptest'
          ) {
            const prevIpv6Mode = extractIpv6Mode(editingProvider.config);
            if (provForm.ipv6Mode !== prevIpv6Mode) {
              configPatch.ipv6Mode = provForm.ipv6Mode;
            }
            const prevIpv6Codes = extractStringArrayField(
              editingProvider.config,
              'ipv6SupportedProbeCodes',
            );
            const ipv6CodesChanged =
              prevIpv6Codes.length !== finalIpv6ProbeCodes.length ||
              prevIpv6Codes.some((id, idx) => id !== finalIpv6ProbeCodes[idx]);
            if (ipv6CodesChanged) {
              configPatch.ipv6SupportedProbeCodes = finalIpv6ProbeCodes;
            }
          }
          if (Object.keys(configPatch).length > 0) {
            patch.config = configPatch;
          }
        }
        await api.providers.update(editingProvider.id, patch);
        setProvModalOpen(false);
        setEditingProvider(null);
        setNotice({ tone: 'success', text: `探针供应商「${provForm.name.trim()}」已更新。` });
      } else {
        const credentials = secretTrimmed
          ? provForm.providerType === 'globalping'
            ? { token: secretTrimmed }
            : { apiKey: secretTrimmed }
          : null;
        const config: Record<string, unknown> = {};
        if (provForm.baseUrl.trim()) {
          config.baseUrl = provForm.baseUrl.trim();
        }
        if (provForm.providerType === 'bt_probe' && finalSelectedNodeIds.length > 0) {
          config.selectedNodeIds = finalSelectedNodeIds;
        }
        if (provForm.providerType === 'bt_probe' || provForm.providerType === 'tcptest') {
          if (provForm.ipv6Mode !== 'disabled') {
            config.ipv6Mode = provForm.ipv6Mode;
          }
          if (finalIpv6ProbeCodes.length > 0) {
            config.ipv6SupportedProbeCodes = finalIpv6ProbeCodes;
          }
        }
        await api.providers.create({
          providerType: provForm.providerType,
          name: provForm.name.trim(),
          priority: priorityNum,
          credentials,
          config,
          dailyBudgetCredits: dailyBudget,
          enabled: provForm.enabled,
        });
        setProvModalOpen(false);
        setProvForm(DEFAULT_PROV_FORM);
        setNotice({ tone: 'success', text: '探针供应商已添加。' });
      }
      await loadAll();
    } catch (err) {
      setProvModalError(
        err instanceof ApiClientError
          ? err.message
          : editingProvider
            ? '更新供应商失败'
            : '添加供应商失败',
      );
    } finally {
      setSavingProv(false);
    }
  };

  const handleToggleProviderEnabled = async (prov: ProviderAccountItem) => {
    setBusyProviderId(prov.id);
    setNotice(null);
    try {
      await api.providers.update(prov.id, { enabled: !prov.enabled });
      setNotice({
        tone: 'success',
        text: `供应商「${prov.name}」已${prov.enabled ? '停用' : '启用'}。`,
      });
      await loadAll();
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '更新供应商状态失败',
      });
    } finally {
      setBusyProviderId(null);
    }
  };

  const handleProviderAction = async (
    prov: ProviderAccountItem,
    action: 'sync' | 'test' | 'resume' | 'delete',
  ) => {
    if (action === 'delete' && !window.confirm(`确认删除供应商「${prov.name}」吗？`)) return;
    setBusyProviderId(prov.id);
    setNotice(null);
    try {
      if (action === 'sync') {
        const res = await api.providers.syncProbes(prov.id);
        setNotice({
          tone: 'success',
          text: `供应商「${prov.name}」已同步 ${res.syncedCount} 个探针目录。`,
        });
      } else if (action === 'test') {
        await api.providers.test(prov.id);
        setNotice({ tone: 'success', text: `供应商「${prov.name}」连通性测试通过。` });
      } else if (action === 'resume') {
        await api.providers.resume(prov.id);
        setNotice({ tone: 'success', text: `供应商「${prov.name}」已解除熔断并清零错误计数。` });
      } else {
        await api.providers.remove(prov.id);
        setNotice({ tone: 'success', text: `供应商「${prov.name}」已删除。` });
      }
      await loadAll();
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '供应商操作失败',
      });
    } finally {
      setBusyProviderId(null);
    }
  };

  // Self-hosted Agent CRUD & Health
  const openCreateAgent = (providerId: string) => {
    setEditingAgent(null);
    setAgentForm(DEFAULT_AGENT_FORM);
    setAgentModalError(null);
    setAgentModalProviderId(providerId);
  };

  const openEditAgent = (providerId: string, ag: SelfHostedAgentItem) => {
    const hasMaskedBaseUrl = ag.baseUrl.includes('****');
    setEditingAgent(ag);
    setAgentForm({
      name: ag.name,
      baseUrl: hasMaskedBaseUrl ? '' : ag.baseUrl,
      secret: '',
      country: ag.country ?? '',
      region: ag.region ?? '',
      isp: ag.isp ?? '',
      probeGroup: ag.probeGroup,
      supportsIpv6: ag.supportsIpv6,
      supportsIcmp: ag.supportsIcmp,
      supportsCustomSniTls: ag.supportsCustomSniTls,
      enabled: ag.enabled,
    });
    setAgentModalError(null);
    setAgentModalProviderId(providerId);
  };

  const handleSaveAgent = async () => {
    if (!agentModalProviderId) return;
    const hasMaskedBaseUrl = Boolean(editingAgent && editingAgent.baseUrl.includes('****'));
    const nextBaseUrl = agentForm.baseUrl.trim();
    if (
      !agentForm.name.trim() ||
      (!nextBaseUrl && !hasMaskedBaseUrl) ||
      (!editingAgent && !agentForm.secret.trim())
    ) {
      setAgentModalError(
        editingAgent
          ? '请完整填写探针名称与公网 Base URL。'
          : '请完整填写探针名称、公网 Base URL 与 HMAC 共享密钥。',
      );
      return;
    }
    setSavingAgent(true);
    setAgentModalError(null);
    setNotice(null);
    try {
      if (editingAgent) {
        const patch: Record<string, unknown> = {
          name: agentForm.name.trim(),
          country: agentForm.country.trim() || null,
          region: agentForm.region.trim() || null,
          isp: agentForm.isp.trim() || null,
          probeGroup: agentForm.probeGroup,
          supportsIpv6: agentForm.supportsIpv6,
          supportsIcmp: agentForm.supportsIcmp,
          supportsCustomSniTls: agentForm.supportsCustomSniTls,
          enabled: agentForm.enabled,
        };
        if (nextBaseUrl && nextBaseUrl !== editingAgent.baseUrl) {
          patch.baseUrl = nextBaseUrl;
        }
        if (agentForm.secret.trim()) {
          patch.secret = agentForm.secret.trim();
        }
        await api.providers.updateAgent(agentModalProviderId, editingAgent.id, patch);
        setAgentModalProviderId(null);
        setEditingAgent(null);
        setNotice({ tone: 'success', text: `自建探针「${agentForm.name.trim()}」已更新。` });
      } else {
        await api.providers.createAgent(agentModalProviderId, {
          name: agentForm.name.trim(),
          baseUrl: agentForm.baseUrl.trim(),
          secret: agentForm.secret.trim(),
          country: agentForm.country.trim() || null,
          region: agentForm.region.trim() || null,
          isp: agentForm.isp.trim() || null,
          probeGroup: agentForm.probeGroup,
          supportsIpv6: agentForm.supportsIpv6,
          supportsIcmp: agentForm.supportsIcmp,
          supportsCustomSniTls: agentForm.supportsCustomSniTls,
          enabled: agentForm.enabled,
        });
        setAgentModalProviderId(null);
        setAgentForm(DEFAULT_AGENT_FORM);
        setNotice({ tone: 'success', text: '自建探针已添加。' });
      }
      await loadAll();
    } catch (err) {
      setAgentModalError(
        err instanceof ApiClientError
          ? err.message
          : editingAgent
            ? '更新自建探针失败'
            : '添加自建探针失败',
      );
    } finally {
      setSavingAgent(false);
    }
  };

  const handleToggleAgentEnabled = async (providerId: string, agent: SelfHostedAgentItem) => {
    setBusyAgentId(agent.id);
    setNotice(null);
    try {
      await api.providers.updateAgent(providerId, agent.id, { enabled: !agent.enabled });
      setNotice({
        tone: 'success',
        text: `自建探针「${agent.name}」已${agent.enabled ? '停用' : '启用'}。`,
      });
      await loadAll();
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '更新自建探针状态失败',
      });
    } finally {
      setBusyAgentId(null);
    }
  };

  const handleCheckAgentHealth = async (providerId: string, agent: SelfHostedAgentItem) => {
    setBusyAgentId(agent.id);
    setNotice(null);
    try {
      const res = await api.providers.checkAgentHealth(providerId, agent.id);
      setNotice({
        tone: res.online ? 'success' : 'danger',
        text: res.online
          ? `自建探针「${agent.name}」健康在线（HTTP ${res.httpStatus} · ${res.latencyMs ?? 0}ms）。`
          : `自建探针「${agent.name}」离线：${res.error ?? `HTTP ${res.httpStatus ?? 'timeout'}`}`,
      });
      await loadAll();
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '健康检查失败',
      });
    } finally {
      setBusyAgentId(null);
    }
  };

  const handleDeleteAgent = async (providerId: string, agent: SelfHostedAgentItem) => {
    if (!window.confirm(`确认删除自建探针「${agent.name}」吗？`)) return;
    try {
      await api.providers.removeAgent(providerId, agent.id);
      await loadAll();
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '删除自建探针失败',
      });
    }
  };

  // Password Change
  const handleChangePassword = async () => {
    if (newPassword.length < 8) {
      setNotice({ tone: 'danger', text: '新密码长度不能少于 8 位。' });
      return;
    }
    if (newPassword !== confirmPassword) {
      setNotice({ tone: 'danger', text: '两次输入的新密码不一致。' });
      return;
    }
    setChangingPwd(true);
    setNotice(null);
    try {
      await api.auth.changePassword(currentPassword, newPassword);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      onPasswordChanged();
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '修改密码失败',
      });
    } finally {
      setChangingPwd(false);
    }
  };

  // Backup Export & Import
  const handleExportBackup = async () => {
    setNotice(null);
    try {
      const data = await api.settings.exportBackup();
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `nodecheck-backup-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      setNotice({
        tone: 'success',
        text: '已导出脱敏配置备份（所有 API Key、订阅链接及密码哈希均已剔除/掩码）。',
      });
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '导出备份失败',
      });
    }
  };

  const handleImportBackupFile = async (file: File | null | undefined) => {
    if (!file) return;
    setNotice(null);
    try {
      const text = await file.text();
      const json = JSON.parse(text) as Record<string, unknown>;
      const res = await api.settings.importBackup(json);
      setNotice({
        tone: 'success',
        text: `备份导入完成：配置项 ${res.imported.settings.length} 项、新增节点 ${res.imported.nodesAdded}（跳过 ${res.imported.nodesSkipped}）、计划 ${res.imported.plansUpserted} 个、通知策略 ${res.imported.policiesUpserted} 个。`,
      });
      await loadAll();
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '解析或导入备份 JSON 失败',
      });
    }
  };

  const activeSectionMeta =
    SETTINGS_SUB_ITEMS.find((item) => item.section === section) ?? SETTINGS_SUB_ITEMS[0]!;

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-lg font-semibold text-[#0F172A]">{activeSectionMeta.title}</h1>
        <p className="text-xs text-slate-500 mt-0.5">{activeSectionMeta.description}</p>
      </div>

      {notice ? <AlertBanner tone={notice.tone}>{notice.text}</AlertBanner> : null}

      {/* Section: Runtime & Retention */}
      {section === 'runtime' ? (
        runtime && costModel && cfAccess ? (
          <Card>
            <CardHeader>
              <div className="flex items-center gap-2">
                <Server className="h-4 w-4 text-slate-500" />
                <CardTitle>全局默认轮询、分片、数据保留期限与配额阈值</CardTitle>
              </div>
              <Button
                variant="primary"
                size="sm"
                onClick={() => void handleSaveSettings('runtime')}
                disabled={savingSettings}
              >
                <Save className="h-3.5 w-3.5" />
                {savingSettings ? '保存中...' : '保存运行参数'}
              </Button>
            </CardHeader>
            <CardContent className="space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
              <div>
                <label htmlFor="set-tz" className="block text-xs text-slate-600 mb-1">
                  默认时区
                </label>
                <Select
                  id="set-tz"
                  value={runtime.defaultTimezone}
                  onChange={(e) => setRuntime({ ...runtime, defaultTimezone: e.target.value })}
                >
                  {COMMON_TIMEZONES.map((tz) => (
                    <option key={tz} value={tz}>
                      {tz}
                    </option>
                  ))}
                </Select>
              </div>
              <div>
                <label htmlFor="set-poll-sec" className="block text-xs text-slate-600 mb-1">
                  默认轮询间隔（秒）
                </label>
                <Input
                  id="set-poll-sec"
                  type="number"
                  min={1}
                  max={300}
                  value={runtime.defaultPollIntervalSec}
                  onChange={(e) =>
                    setRuntime({
                      ...runtime,
                      defaultPollIntervalSec: Number(e.target.value) || 15,
                    })
                  }
                  className="tabular-nums"
                />
              </div>
              <div>
                <label htmlFor="set-max-poll" className="block text-xs text-slate-600 mb-1">
                  最大轮询次数
                </label>
                <Input
                  id="set-max-poll"
                  type="number"
                  min={1}
                  max={60}
                  value={runtime.defaultMaxPollAttempts}
                  onChange={(e) =>
                    setRuntime({
                      ...runtime,
                      defaultMaxPollAttempts: Number(e.target.value) || 10,
                    })
                  }
                  className="tabular-nums"
                />
              </div>
              <div>
                <label htmlFor="set-chunk" className="block text-xs text-slate-600 mb-1">
                  默认分片大小
                </label>
                <Input
                  id="set-chunk"
                  type="number"
                  min={1}
                  max={15}
                  value={runtime.defaultChunkSize}
                  onChange={(e) =>
                    setRuntime({ ...runtime, defaultChunkSize: Number(e.target.value) || 8 })
                  }
                  className="tabular-nums"
                />
              </div>
              <div>
                <label htmlFor="set-deadline" className="block text-xs text-slate-600 mb-1">
                  批次超时（秒）
                </label>
                <Input
                  id="set-deadline"
                  type="number"
                  min={10}
                  max={1800}
                  value={runtime.defaultDeadlineSec}
                  onChange={(e) =>
                    setRuntime({ ...runtime, defaultDeadlineSec: Number(e.target.value) || 300 })
                  }
                  className="tabular-nums"
                />
              </div>
              <div>
                <label htmlFor="set-cf-plan" className="block text-xs text-slate-600 mb-1">
                  Cloudflare 套餐
                </label>
                <Select
                  id="set-cf-plan"
                  value={costModel.cfPlan}
                  onChange={(e) =>
                    setCostModel({ ...costModel, cfPlan: e.target.value as CfPlan })
                  }
                >
                  <option value="free">Workers Free</option>
                  <option value="paid">Workers Paid</option>
                </Select>
              </div>
            </div>

            <Switch
              id="set-queue-saver"
              checked={runtime.queueSaverMode}
              onChange={(v) => setRuntime({ ...runtime, queueSaverMode: v })}
              label="默认启用省队列模式（queueSaverMode）"
            />

            <div className="grid grid-cols-1 sm:grid-cols-3 lg:grid-cols-5 gap-3 pt-2 border-t border-[#E2E8F0]">
              <div>
                <label htmlFor="ret-obs" className="block text-xs text-slate-600 mb-1">
                  观测明细保留（天）
                </label>
                <Input
                  id="ret-obs"
                  type="number"
                  min={1}
                  max={365}
                  value={runtime.retentionDays.observations}
                  onChange={(e) =>
                    setRuntime({
                      ...runtime,
                      retentionDays: {
                        ...runtime.retentionDays,
                        observations: Number(e.target.value) || 14,
                      },
                    })
                  }
                  className="tabular-nums"
                />
              </div>
              <div>
                <label htmlFor="ret-batch" className="block text-xs text-slate-600 mb-1">
                  批次汇总保留（天）
                </label>
                <Input
                  id="ret-batch"
                  type="number"
                  min={1}
                  max={365}
                  value={runtime.retentionDays.batches}
                  onChange={(e) =>
                    setRuntime({
                      ...runtime,
                      retentionDays: {
                        ...runtime.retentionDays,
                        batches: Number(e.target.value) || 90,
                      },
                    })
                  }
                  className="tabular-nums"
                />
              </div>
              <div>
                <label htmlFor="ret-daily" className="block text-xs text-slate-600 mb-1">
                  日统计保留（天）
                </label>
                <Input
                  id="ret-daily"
                  type="number"
                  min={7}
                  max={3650}
                  value={runtime.retentionDays.daily}
                  onChange={(e) =>
                    setRuntime({
                      ...runtime,
                      retentionDays: {
                        ...runtime.retentionDays,
                        daily: Number(e.target.value) || 365,
                      },
                    })
                  }
                  className="tabular-nums"
                />
              </div>
              <div>
                <label htmlFor="cost-warn" className="block text-xs text-slate-600 mb-1">
                  配额黄灯阈值（%）
                </label>
                <Input
                  id="cost-warn"
                  type="number"
                  min={1}
                  max={100}
                  value={costModel.warnPct}
                  onChange={(e) =>
                    setCostModel({ ...costModel, warnPct: Number(e.target.value) || 60 })
                  }
                  className="tabular-nums"
                />
              </div>
              <div>
                <label htmlFor="cost-danger" className="block text-xs text-slate-600 mb-1">
                  配额红灯阈值（%）
                </label>
                <Input
                  id="cost-danger"
                  type="number"
                  min={1}
                  max={100}
                  value={costModel.dangerPct}
                  onChange={(e) =>
                    setCostModel({ ...costModel, dangerPct: Number(e.target.value) || 85 })
                  }
                  className="tabular-nums"
                />
              </div>
            </div>
            </CardContent>
          </Card>
        ) : (
          <div className="py-10 text-center text-xs text-slate-500">正在加载运行参数...</div>
        )
      ) : null}

      {/* Section: IPv6 & Diagnosis */}
      {section === 'ipv6' ? (
        runtime && costModel && cfAccess ? (
          <div className="space-y-4">
            <Card>
              <CardHeader>
                <div className="flex items-center gap-2">
                  <Globe className="h-4 w-4 text-slate-500" />
                  <CardTitle>IPv6 双栈策略与被墙辅助诊断</CardTitle>
                </div>
                <Button
                  variant="primary"
                  size="sm"
                  onClick={() => void handleSaveSettings('ipv6')}
                  disabled={savingSettings}
                >
                  <Save className="h-3.5 w-3.5" />
                  {savingSettings ? '保存中...' : '保存 IPv6 与诊断设置'}
                </Button>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label
                      htmlFor="set-dual-stack-policy"
                      className="block text-xs text-slate-600 mb-1"
                    >
                      默认双栈巡检策略
                    </label>
                    <Select
                      id="set-dual-stack-policy"
                      value={runtime.defaultDualStackPolicy ?? 'dual_both'}
                      onChange={(e) =>
                        setRuntime({
                          ...runtime,
                          defaultDualStackPolicy: e.target.value as DualStackPolicy,
                        })
                      }
                    >
                      <option value="dual_both">双栈并行（同时检测 IPv4 与 IPv6）</option>
                      <option value="prefer_ipv4">优先 IPv4（仅测 IPv4）</option>
                      <option value="prefer_ipv6">优先 IPv6（仅测 IPv6）</option>
                    </Select>
                  </div>
                  <div>
                    <label
                      htmlFor="set-global-aux-ports"
                      className="block text-xs text-slate-600 mb-1"
                    >
                      全局辅助诊断端口（可选，逗号分隔，最多 10 个）
                    </label>
                    <Input
                      id="set-global-aux-ports"
                      value={globalAuxPortsText}
                      onChange={(e) => setGlobalAuxPortsText(e.target.value)}
                      placeholder="例如：22, 80, 443（禁 Ping 时交叉验证 IP 是否被封）"
                      className="font-mono-code"
                    />
                  </div>
                </div>

                <div>
                  <div className="text-xs text-slate-600 mb-1.5">
                    IPv6 兜底探针供应商（当主探针不支持 IPv6 时自动回退，可选多选）
                  </div>
                  {providers.length > 0 ? (
                    <div className="flex flex-wrap gap-2">
                      {providers.map((prov) => {
                        const currentIds = runtime.ipv6FallbackProviderIds ?? [];
                        const checked = currentIds.includes(prov.id);
                        return (
                          <label
                            key={prov.id}
                            className={`inline-flex items-center gap-1.5 rounded border px-2 py-1 text-xs cursor-pointer ${
                              checked
                                ? 'border-[#1D4ED8] bg-blue-50 text-[#1D4ED8]'
                                : 'border-[#E2E8F0] bg-white text-slate-600 hover:bg-slate-50'
                            }`}
                          >
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => {
                                const nextIds = checked
                                  ? currentIds.filter((id) => id !== prov.id)
                                  : [...currentIds, prov.id];
                                setRuntime({
                                  ...runtime,
                                  ipv6FallbackProviderIds: nextIds,
                                });
                              }}
                              className="h-3.5 w-3.5 accent-[#1D4ED8]"
                            />
                            <span>
                              {prov.name} ({PROVIDER_TYPE_LABELS[prov.providerType] ?? prov.providerType})
                            </span>
                          </label>
                        );
                      })}
                    </div>
                  ) : (
                    <div className="text-xs text-slate-400">
                      尚未配置探针供应商，可先在「探针与集群」中添加探针后再指定 IPv6 备用回退源。
                    </div>
                  )}
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <div className="flex items-center gap-2">
                  <Activity className="h-4 w-4 text-slate-500" />
                  <CardTitle>Worker DoH 解析与协议识别信息</CardTitle>
                </div>
                <Badge tone="emerald">0 第三方拨测额度</Badge>
              </CardHeader>
              <CardContent className="space-y-2.5 text-xs text-slate-600">
                <p className="leading-5">{WORKER_DOH_ZERO_CREDITS_NOTE}</p>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                  <div className="rounded-md border border-[#E2E8F0] bg-slate-50/70 p-3 space-y-1">
                    <div className="text-[11px] font-medium text-slate-500">当前 DoH 解析端点</div>
                    <div className="space-y-1 font-mono-code text-[11px] text-[#0F172A]">
                      {(
                        runtime.dohEndpoints && runtime.dohEndpoints.length > 0
                          ? runtime.dohEndpoints
                          : [
                              'https://cloudflare-dns.com/dns-query',
                              'https://dns.alidns.com/resolve',
                            ]
                      ).map((endpoint) => (
                        <div key={endpoint} className="truncate">
                          {endpoint}
                        </div>
                      ))}
                    </div>
                  </div>
                  <div className="rounded-md border border-[#E2E8F0] bg-slate-50/70 p-3 space-y-1">
                    <div className="text-[11px] font-medium text-slate-500">DNS 缓存默认 TTL</div>
                    <div className="text-sm font-semibold text-[#0F172A] tabular-nums">
                      {runtime.dnsCacheDefaultTtlSec ?? 3600} 秒
                    </div>
                    <div className="text-[11px] text-slate-500">
                      可在「节点与订阅」页面随时触发单节点或批量 DoH 协议刷新。
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>
        ) : (
          <div className="py-10 text-center text-xs text-slate-500">正在加载 IPv6 与诊断配置...</div>
        )
      ) : null}

      {/* Section: Providers & Self-Hosted Agents Management */}
      {section === 'providers' ? (
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <Cpu className="h-4 w-4 text-slate-500" />
              <CardTitle>探针供应商与自建探针集群管理</CardTitle>
            </div>
            <Button variant="primary" size="sm" onClick={openCreateProvider}>
              <Plus className="h-3.5 w-3.5" />
              添加探针供应商
            </Button>
          </CardHeader>
          <CardContent className="space-y-3">
          {providers.length === 0 ? (
            <EmptyState
              title="暂无探针供应商"
              description="推荐先添加免费 Globalping 或零 API 费用的自建轻量探针集群。"
            />
          ) : (
            providers.map((prov) => {
              const agents = agentsByProvider[prov.id] ?? [];
              const isPaused = prov.pauseReason !== null;
              const btSelectedIds =
                prov.providerType === 'bt_probe' ? extractSelectedNodeIds(prov.config) : [];
              return (
                <div
                  key={prov.id}
                  className="rounded-lg border border-[#E2E8F0] p-4 space-y-3 bg-slate-50/40"
                >
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-semibold text-[#0F172A]">{prov.name}</span>
                        <Badge tone="cobalt">
                          {PROVIDER_TYPE_LABELS[prov.providerType] ?? prov.providerType}
                        </Badge>
                        <Badge tone={prov.enabled ? 'emerald' : 'neutral'}>
                          {prov.enabled ? '已启用' : '已停用'}
                        </Badge>
                        {isPaused ? (
                          <Badge tone="rose">已熔断：{prov.pauseReason}</Badge>
                        ) : null}
                      </div>
                      <div className="text-xs text-slate-500 tabular-nums">
                        优先级：{prov.priority} · 今日消耗：{prov.usedTodayCredits}
                        {prov.dailyBudgetCredits !== null
                          ? ` / ${prov.dailyBudgetCredits} credits`
                          : ' credits'}
                        {prov.hasCredentials ? ' · 凭据已加密掩码' : ' · 无密钥（匿名/免费模式）'}
                        {prov.providerType === 'bt_probe'
                          ? btSelectedIds.length > 0
                            ? ` · 已指定 ${btSelectedIds.length} 个测试节点`
                            : ' · 测试节点：按计划分组自动选择'
                          : ''}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                      <Button
                        variant="outline"
                        size="xs"
                        disabled={busyProviderId === prov.id}
                        onClick={() => void handleProviderAction(prov, 'sync')}
                      >
                        <RefreshCw className="h-3 w-3" />
                        同步探针
                      </Button>
                      <Button
                        variant="outline"
                        size="xs"
                        disabled={busyProviderId === prov.id}
                        onClick={() => void handleProviderAction(prov, 'test')}
                      >
                        测试连接
                      </Button>
                      {isPaused ? (
                        <Button
                          variant="outline"
                          size="xs"
                          disabled={busyProviderId === prov.id}
                          onClick={() => void handleProviderAction(prov, 'resume')}
                        >
                          <RotateCcw className="h-3 w-3" />
                          恢复熔断
                        </Button>
                      ) : null}
                      <Button
                        variant="outline"
                        size="xs"
                        aria-label={`编辑供应商 ${prov.name}`}
                        disabled={busyProviderId === prov.id}
                        onClick={() => openEditProvider(prov)}
                      >
                        <Edit2 className="h-3 w-3" />
                        编辑
                      </Button>
                      <Button
                        variant="ghost"
                        size="xs"
                        aria-label={`${prov.enabled ? '停用' : '启用'}供应商 ${prov.name}`}
                        disabled={busyProviderId === prov.id}
                        onClick={() => void handleToggleProviderEnabled(prov)}
                      >
                        {prov.enabled ? '停用' : '启用'}
                      </Button>
                      {prov.providerType === 'self_hosted' ? (
                        <Button
                          variant="primary"
                          size="xs"
                          onClick={() => openCreateAgent(prov.id)}
                        >
                          <Plus className="h-3 w-3" />
                          添加探针节点
                        </Button>
                      ) : null}
                      <Button
                        variant="ghost"
                        size="xs"
                        aria-label={`删除供应商 ${prov.name}`}
                        className="text-rose-600"
                        onClick={() => void handleProviderAction(prov, 'delete')}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </div>

                  {/* Self-hosted agents list */}
                  {prov.providerType === 'self_hosted' ? (
                    <div className="rounded-md border border-[#E2E8F0] bg-white overflow-hidden">
                      <div className="bg-slate-50 px-3 py-1.5 border-b border-[#E2E8F0] text-[11px] font-semibold text-slate-600">
                        自建探针节点列表（{agents.length} 个）
                      </div>
                      {agents.length === 0 ? (
                        <div className="px-3 py-4 text-center text-xs text-slate-400">
                          尚未注册自建探针实例，点击右上角「添加探针节点」接入 Go 轻量探针。
                        </div>
                      ) : (
                        <div className="divide-y divide-slate-100">
                          {agents.map((ag) => (
                            <div
                              key={ag.id}
                              className="px-3 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs"
                            >
                              <div className="space-y-0.5">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="font-medium text-[#0F172A]">{ag.name}</span>
                                  <Badge tone={ag.enabled ? 'emerald' : 'neutral'}>
                                    {ag.enabled ? '已启用' : '已停用'}
                                  </Badge>
                                  <Badge tone={ag.online ? 'emerald' : 'rose'}>
                                    {ag.online ? '在线' : '离线'}
                                  </Badge>
                                  <Badge tone="neutral">{PROBE_GROUP_LABELS[ag.probeGroup]}</Badge>
                                  {ag.supportsIpv6 ? <Badge tone="cobalt">IPv6</Badge> : null}
                                  {ag.supportsCustomSniTls ? (
                                    <Badge tone="cobalt">独立 TLS-SNI</Badge>
                                  ) : null}
                                </div>
                                <div className="font-mono-code text-[11px] text-slate-500">
                                  {ag.baseUrl} · 上次健康检查：{formatDateTime(ag.lastHealthAt)}
                                </div>
                              </div>
                              <div className="flex items-center gap-1.5">
                                <Button
                                  variant="outline"
                                  size="xs"
                                  disabled={busyAgentId === ag.id}
                                  onClick={() => void handleCheckAgentHealth(prov.id, ag)}
                                >
                                  <Activity className="h-3 w-3" />
                                  健康检查
                                </Button>
                                <Button
                                  variant="outline"
                                  size="xs"
                                  aria-label={`编辑探针 ${ag.name}`}
                                  disabled={busyAgentId === ag.id}
                                  onClick={() => openEditAgent(prov.id, ag)}
                                >
                                  <Edit2 className="h-3 w-3" />
                                  编辑
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="xs"
                                  aria-label={`${ag.enabled ? '停用' : '启用'}探针 ${ag.name}`}
                                  disabled={busyAgentId === ag.id}
                                  onClick={() => void handleToggleAgentEnabled(prov.id, ag)}
                                >
                                  {ag.enabled ? '停用' : '启用'}
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="xs"
                                  aria-label={`删除探针 ${ag.name}`}
                                  className="text-rose-600"
                                  onClick={() => void handleDeleteAgent(prov.id, ag)}
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                </Button>
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  ) : null}
                </div>
              );
            })
          )}
          </CardContent>
        </Card>
      ) : null}

      {/* Section: Security & Access */}
      {section === 'security' ? (
        <div className="space-y-4">
          <Card>
            <CardHeader>
              <div className="flex items-center gap-2">
                <KeyRound className="h-4 w-4 text-slate-500" />
                <CardTitle>修改管理员密码</CardTitle>
              </div>
              {mustChangePwd ? <Badge tone="amber">建议立即修改初始密码</Badge> : null}
            </CardHeader>
            <CardContent className="space-y-3">
              <p className="text-xs text-slate-500">
                使用 PBKDF2-SHA256（100,000 次迭代）存储哈希；改密成功后将立即吊销所有已登录会话并重新登录。
              </p>
              <div>
                <label htmlFor="pwd-current" className="block text-xs font-medium text-slate-700 mb-1">
                  当前密码
                </label>
                <Input
                  id="pwd-current"
                  type="password"
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  autoComplete="current-password"
                />
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <div>
                  <label htmlFor="pwd-new" className="block text-xs font-medium text-slate-700 mb-1">
                    新密码（至少 8 位）
                  </label>
                  <Input
                    id="pwd-new"
                    type="password"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    autoComplete="new-password"
                  />
                </div>
                <div>
                  <label htmlFor="pwd-confirm" className="block text-xs font-medium text-slate-700 mb-1">
                    确认新密码
                  </label>
                  <Input
                    id="pwd-confirm"
                    type="password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    autoComplete="new-password"
                  />
                </div>
              </div>
              <Button
                variant="primary"
                size="sm"
                disabled={changingPwd || !currentPassword || newPassword.length < 8}
                onClick={handleChangePassword}
              >
                {changingPwd ? '更新中...' : '更新密码并注销旧会话'}
              </Button>
            </CardContent>
          </Card>

          {runtime && costModel && cfAccess ? (
            <Card>
              <CardHeader>
                <div className="flex items-center gap-2">
                  <Shield className="h-4 w-4 text-slate-500" />
                  <CardTitle>Cloudflare Access 鉴权模式（JWT JWKS 校验）</CardTitle>
                </div>
                <Button
                  variant="primary"
                  size="sm"
                  onClick={() => void handleSaveSettings('security')}
                  disabled={savingSettings}
                >
                  <Save className="h-3.5 w-3.5" />
                  {savingSettings ? '保存中...' : '保存访问控制'}
                </Button>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <div>
                    <label htmlFor="cf-access-mode" className="block text-xs text-slate-600 mb-1">
                      模式
                    </label>
                    <Select
                      id="cf-access-mode"
                      value={cfAccess.mode}
                      onChange={(e) =>
                        setCfAccess({
                          ...cfAccess,
                          mode: e.target.value as CfAccessSettingsDoc['mode'],
                        })
                      }
                    >
                      <option value="off">关闭（仅本地管理员密码）</option>
                      <option value="dual_layer">双层验证（Access JWT + 本地密码）</option>
                      <option value="sso_bypass">SSO 直通（JWT + 邮箱白名单）</option>
                    </Select>
                  </div>
                  <div>
                    <label htmlFor="cf-access-domain" className="block text-xs text-slate-600 mb-1">
                      Team Domain
                    </label>
                    <Input
                      id="cf-access-domain"
                      value={cfAccess.teamDomain ?? ''}
                      disabled={cfAccess.mode === 'off'}
                      onChange={(e) =>
                        setCfAccess({ ...cfAccess, teamDomain: e.target.value || null })
                      }
                      placeholder="yourteam.cloudflareaccess.com"
                      className="font-mono-code"
                    />
                  </div>
                  <div>
                    <label htmlFor="cf-access-aud" className="block text-xs text-slate-600 mb-1">
                      Application AUD
                    </label>
                    <Input
                      id="cf-access-aud"
                      value={cfAccess.aud ?? ''}
                      disabled={cfAccess.mode === 'off'}
                      onChange={(e) => setCfAccess({ ...cfAccess, aud: e.target.value || null })}
                      placeholder="64 位十六进制 AUD Tag"
                      className="font-mono-code"
                    />
                  </div>
                </div>
                {cfAccess.mode !== 'off' ? (
                  <div>
                    <label htmlFor="cf-access-emails" className="block text-xs text-slate-600 mb-1">
                      允许登录的邮箱白名单（逗号分隔）
                    </label>
                    <Input
                      id="cf-access-emails"
                      value={cfAccessEmailsText}
                      onChange={(e) => setCfAccessEmailsText(e.target.value)}
                      placeholder="admin@example.com, ops@example.com"
                      className="font-mono-code"
                    />
                  </div>
                ) : null}
              </CardContent>
            </Card>
          ) : (
            <div className="py-6 text-center text-xs text-slate-500">
              正在加载 Cloudflare Access 配置...
            </div>
          )}

          <SystemUpdateCard
            updateInfo={updateInfo}
            updateLoading={updateLoading}
            skipInitialFetch={skipInitialUpdateFetch}
            onUpdateInfoChange={onUpdateInfoChange}
          />
        </div>
      ) : null}

      {/* Section: Backup & Restore */}
      {section === 'backup' ? (
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <Shield className="h-4 w-4 text-slate-500" />
              <CardTitle>配置备份导出与恢复</CardTitle>
            </div>
          </CardHeader>
          <CardContent className="space-y-4">
            <p className="text-xs text-slate-600 leading-5">
              导出 JSON 包含全局设置、节点清单、检测计划与通知策略；<strong>绝不包含</strong>
              明文密码哈希、API Key、Webhook 密钥或订阅明文链接（敏感字段均已自动脱敏）。
            </p>
            <div className="flex flex-wrap items-center gap-2.5">
              <Button variant="outline" size="sm" onClick={handleExportBackup}>
                <Download className="h-3.5 w-3.5" />
                导出脱敏备份 JSON
              </Button>
              <input
                ref={backupFileRef}
                type="file"
                accept=".json,application/json"
                className="hidden"
                aria-label="导入配置备份文件"
                onChange={(e) => void handleImportBackupFile(e.target.files?.[0])}
              />
              <Button
                variant="primary"
                size="sm"
                onClick={() => backupFileRef.current?.click()}
              >
                <Upload className="h-3.5 w-3.5" />
                从 JSON 文件恢复
              </Button>
            </div>
          </CardContent>
        </Card>
      ) : null}

      {/* Create / Edit Provider Modal */}
      <Modal
        open={provModalOpen}
        onClose={() => {
          setProvModalError(null);
          setEditingProvider(null);
          setProvModalOpen(false);
        }}
        title={editingProvider ? `编辑探针供应商：${editingProvider.name}` : '添加探针供应商'}
        footer={
          <>
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                setProvModalError(null);
                setEditingProvider(null);
                setProvModalOpen(false);
              }}
            >
              取消
            </Button>
            <Button variant="primary" size="sm" onClick={handleSaveProvider} disabled={savingProv}>
              {savingProv ? '保存中...' : '保存供应商'}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          {provModalError ? <AlertBanner tone="danger">{provModalError}</AlertBanner> : null}
          <div>
            <label htmlFor="prov-type" className="block text-xs font-medium text-slate-700 mb-1">
              供应商类型
            </label>
            <Select
              id="prov-type"
              value={provForm.providerType}
              disabled={Boolean(editingProvider)}
              onChange={(e) =>
                setProvForm((f) => ({ ...f, providerType: e.target.value as ProviderType }))
              }
            >
              {PROVIDER_TYPES.map((t) => (
                <option key={t} value={t}>
                  {PROVIDER_TYPE_LABELS[t]}
                </option>
              ))}
            </Select>
          </div>
          <div className="grid grid-cols-3 gap-2.5">
            <div className="col-span-2">
              <label htmlFor="prov-name" className="block text-xs font-medium text-slate-700 mb-1">
                显示名称
              </label>
              <Input
                id="prov-name"
                value={provForm.name}
                onChange={(e) => setProvForm((f) => ({ ...f, name: e.target.value }))}
                placeholder="例如：Globalping 免费主源"
              />
            </div>
            <div>
              <label htmlFor="prov-prio" className="block text-xs font-medium text-slate-700 mb-1">
                优先级
              </label>
              <Input
                id="prov-prio"
                type="number"
                min={1}
                max={1000}
                value={provForm.priority}
                onChange={(e) => setProvForm((f) => ({ ...f, priority: e.target.value }))}
                className="tabular-nums"
              />
            </div>
          </div>

          {provForm.providerType !== 'self_hosted' ? (
            <>
              <div>
                <label htmlFor="prov-secret" className="block text-xs font-medium text-slate-700 mb-1">
                  {provForm.providerType === 'globalping'
                    ? 'Globalping Token（可选，绑定可提额至 500/h）'
                    : 'API Key / 令牌（AES-256-GCM 加密存储）'}
                  {editingProvider ? '（留空保持原凭据不变）' : ''}
                </label>
                <Input
                  id="prov-secret"
                  type="password"
                  value={provForm.credentialSecret}
                  onChange={(e) => setProvForm((f) => ({ ...f, credentialSecret: e.target.value }))}
                  placeholder={editingProvider ? '留空保持原凭据不变' : undefined}
                  className="font-mono-code"
                />
              </div>
              <div className="grid grid-cols-2 gap-2.5">
                <div>
                  <label htmlFor="prov-url" className="block text-xs font-medium text-slate-700 mb-1">
                    自定义 Base URL（可选）
                  </label>
                  <Input
                    id="prov-url"
                    value={provForm.baseUrl}
                    onChange={(e) => setProvForm((f) => ({ ...f, baseUrl: e.target.value }))}
                    placeholder={
                      typeof editingProvider?.config.baseUrl === 'string' &&
                      editingProvider.config.baseUrl.includes('****')
                        ? '留空保持原脱敏地址不变，或重新输入完整地址'
                        : '留空使用官方地址'
                    }
                    className="font-mono-code"
                  />
                </div>
                <div>
                  <label htmlFor="prov-budget" className="block text-xs font-medium text-slate-700 mb-1">
                    日预算上限（credits，可选）
                  </label>
                  <Input
                    id="prov-budget"
                    type="number"
                    min={0}
                    value={provForm.dailyBudgetCredits}
                    onChange={(e) =>
                      setProvForm((f) => ({ ...f, dailyBudgetCredits: e.target.value }))
                    }
                    placeholder="留空不限"
                    className="tabular-nums"
                  />
                </div>
              </div>

              {provForm.providerType === 'bt_probe' ? (
                <div className="rounded-md border border-[#E2E8F0] bg-slate-50/60 p-3 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <div className="text-xs font-medium text-slate-700">
                        指定宝塔测试节点（多选，可选）
                      </div>
                      <div className="text-[11px] text-slate-500">
                        留空则按检测计划分组自动选择；指定城市/地区节点后，仅向已选节点发起拨测（1 积分/节点/次）
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5">
                      {editingProvider ? (
                        <Button
                          variant="outline"
                          size="xs"
                          disabled={btProbesSyncing || btProbesLoading}
                          onClick={() => void handleSyncBtProbesInModal()}
                        >
                          <RefreshCw
                            className={`h-3 w-3 ${btProbesSyncing ? 'animate-spin' : ''}`}
                          />
                          {btProbesSyncing ? '同步中...' : '同步节点'}
                        </Button>
                      ) : null}
                      {provForm.selectedNodeIds.length > 0 ? (
                        <Button
                          variant="ghost"
                          size="xs"
                          onClick={() =>
                            setProvForm((f) => ({ ...f, selectedNodeIds: [] }))
                          }
                        >
                          清空已选
                        </Button>
                      ) : null}
                    </div>
                  </div>

                  {provForm.selectedNodeIds.length > 0 ? (
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[11px] text-slate-500 tabular-nums">
                        已选 {provForm.selectedNodeIds.length} 个：
                      </span>
                      {provForm.selectedNodeIds.map((id) => {
                        const info = btProbeMap.get(id);
                        return (
                          <span
                            key={id}
                            className="inline-flex items-center gap-1 rounded bg-blue-50 border border-blue-200 px-1.5 py-0.5 text-[11px] text-blue-800"
                          >
                            <span>{info ? `${info.displayName} (${id})` : `节点 ${id}`}</span>
                            <button
                              type="button"
                              aria-label={`移除测试节点 ${id}`}
                              className="text-blue-500 hover:text-blue-900 font-semibold leading-none"
                              onClick={() => toggleBtNodeId(id)}
                            >
                              ×
                            </button>
                          </span>
                        );
                      })}
                    </div>
                  ) : null}

                  {editingProvider ? (
                    <>
                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                        <div className="sm:col-span-2">
                          <Input
                            id="prov-bt-probe-search"
                            value={btProbeSearch}
                            onChange={(e) => setBtProbeSearch(e.target.value)}
                            placeholder="搜索城市、省份、运营商或节点 ID..."
                          />
                        </div>
                        <div>
                          <Select
                            id="prov-bt-probe-group"
                            aria-label="按地区分组筛选宝塔测试节点"
                            value={btProbeGroupFilter}
                            onChange={(e) =>
                              setBtProbeGroupFilter(e.target.value as 'all' | ProbeGroup)
                            }
                          >
                            <option value="all">全部分组（{btProbes.length}）</option>
                            {PROBE_GROUPS.map((g) => (
                              <option key={g} value={g}>
                                {PROBE_GROUP_LABELS[g]}
                              </option>
                            ))}
                          </Select>
                        </div>
                      </div>

                      <div className="max-h-48 overflow-y-auto rounded border border-[#E2E8F0] bg-white divide-y divide-slate-100">
                        {btProbesLoading ? (
                          <div className="px-3 py-4 text-center text-xs text-slate-400">
                            正在加载宝塔节点目录...
                          </div>
                        ) : btProbes.length === 0 ? (
                          <div className="px-3 py-4 text-center text-xs text-slate-500">
                            尚未同步宝塔节点目录，请先点击右上角「同步节点」拉取省市及海外节点，或在下方手动输入节点 ID。
                          </div>
                        ) : filteredBtProbes.length === 0 ? (
                          <div className="px-3 py-4 text-center text-xs text-slate-400">
                            未找到匹配的测试节点
                          </div>
                        ) : (
                          filteredBtProbes.map((probe) => {
                            const checked = provForm.selectedNodeIds.includes(probe.probeCode);
                            return (
                              <label
                                key={probe.id}
                                className="flex items-center justify-between gap-2 px-2.5 py-1.5 text-xs hover:bg-slate-50 cursor-pointer"
                              >
                                <span className="flex items-center gap-2 min-w-0">
                                  <input
                                    type="checkbox"
                                    checked={checked}
                                    onChange={() => toggleBtNodeId(probe.probeCode)}
                                    className="rounded border-slate-300 text-[#1D4ED8] focus:ring-[#1D4ED8]"
                                  />
                                  <span className="truncate text-slate-800">
                                    {probe.displayName}
                                  </span>
                                  <span className="font-mono-code text-[11px] text-slate-400 shrink-0">
                                    ID:{probe.probeCode}
                                  </span>
                                </span>
                                <Badge tone="neutral">{PROBE_GROUP_LABELS[probe.probeGroup]}</Badge>
                              </label>
                            );
                          })
                        )}
                      </div>
                    </>
                  ) : null}

                  <div className="flex items-center gap-2">
                    <Input
                      id="prov-bt-manual-nodes"
                      value={provForm.manualNodeIdsText}
                      onChange={(e) =>
                        setProvForm((f) => ({ ...f, manualNodeIdsText: e.target.value }))
                      }
                      placeholder="手动添加节点 ID（逗号分隔，如：1, 101805, -840）"
                      className="font-mono-code"
                    />
                    <Button
                      variant="outline"
                      size="xs"
                      disabled={!provForm.manualNodeIdsText.trim()}
                      onClick={handleAddManualBtNodeIds}
                    >
                      添加 ID
                    </Button>
                  </div>
                </div>
              ) : null}

              {provForm.providerType === 'bt_probe' || provForm.providerType === 'tcptest' ? (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 pt-1">
                  <div>
                    <label
                      htmlFor="prov-ipv6-mode"
                      className="block text-xs font-medium text-slate-700 mb-1"
                    >
                      IPv6 探测模式（ipv6Mode）
                    </label>
                    <Select
                      id="prov-ipv6-mode"
                      value={provForm.ipv6Mode}
                      onChange={(e) =>
                        setProvForm((f) => ({
                          ...f,
                          ipv6Mode: e.target.value as Ipv6Mode,
                        }))
                      }
                    >
                      <option value="disabled">禁用 IPv6（默认，走兜底探针）</option>
                      <option value="literal_pass_through">IPv6 字面量直传</option>
                      <option value="native_param">原生 IPv6 参数</option>
                    </Select>
                  </div>
                  <div>
                    <label
                      htmlFor="prov-ipv6-probes"
                      className="block text-xs font-medium text-slate-700 mb-1"
                    >
                      支持 IPv6 的探针节点 ID（可选）
                    </label>
                    <Input
                      id="prov-ipv6-probes"
                      value={provForm.ipv6SupportedProbeCodesText}
                      disabled={provForm.ipv6Mode === 'disabled'}
                      onChange={(e) =>
                        setProvForm((f) => ({
                          ...f,
                          ipv6SupportedProbeCodesText: e.target.value,
                        }))
                      }
                      placeholder={
                        provForm.providerType === 'bt_probe'
                          ? '逗号分隔，如：1, 101805'
                          : '逗号分隔的探针编码'
                      }
                      className="font-mono-code"
                    />
                  </div>
                </div>
              ) : null}
            </>
          ) : null}

          <Switch
            id="prov-enabled"
            checked={provForm.enabled}
            onChange={(v) => setProvForm((f) => ({ ...f, enabled: v }))}
            label={editingProvider ? '启用该探针供应商' : '创建后立即启用'}
          />
        </div>
      </Modal>

      {/* Create / Edit Self-Hosted Agent Modal */}
      <Modal
        open={Boolean(agentModalProviderId)}
        onClose={() => {
          setAgentModalError(null);
          setEditingAgent(null);
          setAgentModalProviderId(null);
        }}
        title={editingAgent ? `编辑自建探针：${editingAgent.name}` : '注册自建探针节点'}
        subtitle="采用 HMAC-SHA256 双向签名防重放，支持独立 TLS-SNI 握手与 IPv6"
        footer={
          <>
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                setAgentModalError(null);
                setEditingAgent(null);
                setAgentModalProviderId(null);
              }}
            >
              取消
            </Button>
            <Button variant="primary" size="sm" onClick={handleSaveAgent} disabled={savingAgent}>
              {savingAgent ? '保存中...' : '保存探针节点'}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          {agentModalError ? <AlertBanner tone="danger">{agentModalError}</AlertBanner> : null}
          <div className="grid grid-cols-2 gap-2.5">
            <div>
              <label htmlFor="ag-name" className="block text-xs font-medium text-slate-700 mb-1">
                探针名称
              </label>
              <Input
                id="ag-name"
                value={agentForm.name}
                onChange={(e) => setAgentForm((f) => ({ ...f, name: e.target.value }))}
                placeholder="上海电信自建探针"
              />
            </div>
            <div>
              <label htmlFor="ag-group" className="block text-xs font-medium text-slate-700 mb-1">
                探针区域分组
              </label>
              <Select
                id="ag-group"
                value={agentForm.probeGroup}
                onChange={(e) =>
                  setAgentForm((f) => ({ ...f, probeGroup: e.target.value as ProbeGroup }))
                }
              >
                {PROBE_GROUPS.map((g) => (
                  <option key={g} value={g}>
                    {PROBE_GROUP_LABELS[g]}
                  </option>
                ))}
              </Select>
            </div>
          </div>
          <div>
            <label htmlFor="ag-url" className="block text-xs font-medium text-slate-700 mb-1">
              探针公网 Base URL（HTTPS）
              {editingAgent?.baseUrl.includes('****') ? '（留空保持原脱敏地址不变）' : ''}
            </label>
            <Input
              id="ag-url"
              value={agentForm.baseUrl}
              onChange={(e) => setAgentForm((f) => ({ ...f, baseUrl: e.target.value }))}
              placeholder={
                editingAgent?.baseUrl.includes('****')
                  ? '留空保持原脱敏地址不变，或输入新 HTTPS 地址'
                  : 'https://probe-sh-ct.example.com'
              }
              className="font-mono-code"
            />
          </div>
          <div>
            <label htmlFor="ag-secret" className="block text-xs font-medium text-slate-700 mb-1">
              HMAC 共享密钥（AES-256-GCM 加密存储）
              {editingAgent ? '（留空保持原密钥不变）' : ''}
            </label>
            <Input
              id="ag-secret"
              type="password"
              value={agentForm.secret}
              onChange={(e) => setAgentForm((f) => ({ ...f, secret: e.target.value }))}
              placeholder={editingAgent ? '留空保持原密钥不变' : undefined}
              className="font-mono-code"
            />
          </div>
          <div className="grid grid-cols-3 gap-2">
            <div>
              <label htmlFor="ag-country" className="block text-xs text-slate-600 mb-1">
                国家/地区
              </label>
              <Input
                id="ag-country"
                value={agentForm.country}
                onChange={(e) => setAgentForm((f) => ({ ...f, country: e.target.value }))}
              />
            </div>
            <div>
              <label htmlFor="ag-region" className="block text-xs text-slate-600 mb-1">
                省市
              </label>
              <Input
                id="ag-region"
                value={agentForm.region}
                onChange={(e) => setAgentForm((f) => ({ ...f, region: e.target.value }))}
              />
            </div>
            <div>
              <label htmlFor="ag-isp" className="block text-xs text-slate-600 mb-1">
                运营商
              </label>
              <Input
                id="ag-isp"
                value={agentForm.isp}
                onChange={(e) => setAgentForm((f) => ({ ...f, isp: e.target.value }))}
              />
            </div>
          </div>
          <div className="flex flex-wrap gap-4 pt-1">
            <Switch
              id="ag-ipv6"
              checked={agentForm.supportsIpv6}
              onChange={(v) => setAgentForm((f) => ({ ...f, supportsIpv6: v }))}
              label="支持 IPv6"
            />
            <Switch
              id="ag-icmp"
              checked={agentForm.supportsIcmp}
              onChange={(v) => setAgentForm((f) => ({ ...f, supportsIcmp: v }))}
              label="支持 ICMP"
            />
            <Switch
              id="ag-tls"
              checked={agentForm.supportsCustomSniTls}
              onChange={(v) => setAgentForm((f) => ({ ...f, supportsCustomSniTls: v }))}
              label="支持独立 TLS-SNI"
            />
            <Switch
              id="ag-enabled"
              checked={agentForm.enabled}
              onChange={(v) => setAgentForm((f) => ({ ...f, enabled: v }))}
              label="启用该自建探针"
            />
          </div>
        </div>
      </Modal>
    </div>
  );
}
