import { Bell, Edit2, Info, Lock, Plus, RefreshCw, Send, Trash2 } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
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
  Textarea,
} from '../components/ui/primitives';
import {
  api,
  ApiClientError,
  type NotificationChannelItem,
  type NotificationLogItem,
  type NotificationPolicyItem,
} from '../lib/api';
import { CHANNEL_TYPE_LABELS, COMMON_TIMEZONES, formatDateTime } from '../lib/utils';

const CHANNEL_TYPES = [
  'telegram',
  'feishu',
  'wecom',
  'pushplus',
  'email_cf',
  'email_resend',
  'email_brevo',
  'webhook',
  'apprise',
] as const;

interface ChannelFieldSpec {
  key: string;
  label: string;
  placeholder: string;
  secret?: boolean;
  multiline?: boolean;
  optional?: boolean;
}

const CHANNEL_FIELDS: Record<string, ChannelFieldSpec[]> = {
  telegram: [
    { key: 'botToken', label: 'Bot Token', placeholder: '123456:ABC-DEF...', secret: true },
    { key: 'chatId', label: 'Chat ID', placeholder: '-1001234567890 或用户数字 ID' },
    {
      key: 'parseMode',
      label: '解析格式（HTML 富文本 / text / MarkdownV2，默认 HTML）',
      placeholder: 'HTML',
      optional: true,
    },
    {
      key: 'apiBaseUrl',
      label: '自定义 API 反代（可选）',
      placeholder: 'https://api.telegram.org',
      secret: true,
      optional: true,
    },
  ],
  feishu: [
    { key: 'webhookUrl', label: '飞书 Webhook URL', placeholder: 'https://open.feishu.cn/open-apis/bot/v2/hook/...', secret: true },
    { key: 'secret', label: '加签密钥（可选，HMAC-SHA256）', placeholder: '留空表示不启用签名', secret: true, optional: true },
    {
      key: 'msgType',
      label: '消息格式（interactive 富文本卡片 / text，默认 interactive）',
      placeholder: 'interactive',
      optional: true,
    },
  ],
  wecom: [
    { key: 'webhookUrl', label: '企业微信 Webhook URL', placeholder: 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...', secret: true },
    { key: 'msgType', label: '消息格式（markdown 富文本 / text）', placeholder: 'markdown', optional: true },
  ],
  pushplus: [
    { key: 'token', label: 'PushPlus Token', placeholder: '输入 PushPlus Token', secret: true },
    { key: 'topic', label: '群组编码（可选）', placeholder: '留空为一对一推送', optional: true },
    { key: 'template', label: '模板（html / markdown / txt）', placeholder: 'html', optional: true },
  ],
  email_cf: [
    { key: 'from', label: '发件人邮箱', placeholder: 'alerts@example.com' },
    { key: 'to', label: '收件人（逗号分隔）', placeholder: 'ops@example.com' },
    { key: 'subjectPrefix', label: '主题前缀（可选）', placeholder: '[NodeCheck]', optional: true },
  ],
  email_resend: [
    { key: 'apiKey', label: 'Resend API Key', placeholder: 're_...', secret: true },
    { key: 'from', label: '发件人邮箱', placeholder: 'NodeCheck <alerts@example.com>' },
    { key: 'to', label: '收件人（逗号分隔）', placeholder: 'ops@example.com' },
    { key: 'subjectPrefix', label: '主题前缀（可选）', placeholder: '[NodeCheck]', optional: true },
  ],
  email_brevo: [
    { key: 'apiKey', label: 'Brevo API Key', placeholder: 'xkeysib-...', secret: true },
    { key: 'from', label: '发件人邮箱', placeholder: 'alerts@example.com' },
    { key: 'fromName', label: '发件人名称（可选）', placeholder: 'NodeCheck', optional: true },
    { key: 'to', label: '收件人（逗号分隔）', placeholder: 'ops@example.com' },
  ],
  webhook: [
    { key: 'url', label: '目标 Webhook URL（已启用 SSRF 拦截）', placeholder: 'https://hooks.example.com/notify', secret: true },
    { key: 'method', label: 'HTTP 方法（POST / PUT）', placeholder: 'POST', optional: true },
    {
      key: 'bodyTemplate',
      label: '受限 JSON 模板（支持 {{title}} / {{content}}）',
      placeholder: '{"title":"{{title}}","text":"{{content}}"}',
      multiline: true,
      optional: true,
    },
  ],
  apprise: [
    { key: 'url', label: 'Apprise API URL', placeholder: 'https://apprise.example.com/notify', secret: true },
    { key: 'urls', label: '目标 URLs（可选）', placeholder: 'tgram://...', secret: true, optional: true },
  ],
};

export function NotificationsPage() {
  const [activeTab, setActiveTab] = useState<'channels' | 'policies' | 'logs'>('channels');

  const [channels, setChannels] = useState<NotificationChannelItem[]>([]);
  const [policies, setPolicies] = useState<NotificationPolicyItem[]>([]);
  const [logs, setLogs] = useState<NotificationLogItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ tone: 'success' | 'danger' | 'info'; text: string } | null>(
    null,
  );

  // Channel modal state
  const [channelModalOpen, setChannelModalOpen] = useState(false);
  const [editingChannel, setEditingChannel] = useState<NotificationChannelItem | null>(null);
  const [chName, setChName] = useState('');
  const [chType, setChType] = useState<string>('telegram');
  const [chEnabled, setChEnabled] = useState(true);
  const [chConfig, setChConfig] = useState<Record<string, string>>({});
  const [channelModalError, setChannelModalError] = useState<string | null>(null);

  // Policy modal state
  const [policyModalOpen, setPolicyModalOpen] = useState(false);
  const [editingPolicy, setEditingPolicy] = useState<NotificationPolicyItem | null>(null);
  const [polName, setPolName] = useState('');
  const [polChannelIds, setPolChannelIds] = useState<string[]>([]);
  const [polContentMode, setPolContentMode] = useState<'abnormal_only' | 'all_nodes'>('abnormal_only');
  const [polAggregationMode, setPolAggregationMode] = useState<'batch_summary' | 'per_node'>('batch_summary');
  const [polTriggerMode, setPolTriggerMode] = useState<
    'every_run' | 'state_change_only' | 'incident_and_recovery'
  >('incident_and_recovery');
  const [polCooldownMin, setPolCooldownMin] = useState(60);
  const [polRepeatHr, setPolRepeatHr] = useState(0);
  const [polSystemAlerts, setPolSystemAlerts] = useState(true);
  const [polQuietEnabled, setPolQuietEnabled] = useState(false);
  const [polQuietStart, setPolQuietStart] = useState('23:00');
  const [polQuietEnd, setPolQuietEnd] = useState('07:30');
  const [polQuietTz, setPolQuietTz] = useState('Asia/Shanghai');
  const [polMorningDigest, setPolMorningDigest] = useState(true);
  const [policyModalError, setPolicyModalError] = useState<string | null>(null);

  const [logStatusFilter, setLogStatusFilter] = useState('');
  const [saving, setSaving] = useState(false);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [chRes, polRes, logsRes] = await Promise.all([
        api.notifications.listChannels(),
        api.notifications.listPolicies(),
        api.notifications.listLogs({ status: logStatusFilter || undefined, limit: 80 }),
      ]);
      setChannels(chRes.items);
      setPolicies(polRes.items);
      setLogs(logsRes.items);
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '加载通知配置失败',
      });
    } finally {
      setLoading(false);
    }
  }, [logStatusFilter]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  // Channel Handlers
  const openCreateChannel = () => {
    setEditingChannel(null);
    setChName('');
    setChType('telegram');
    setChEnabled(true);
    setChConfig({});
    setChannelModalError(null);
    setChannelModalOpen(true);
  };

  const openEditChannel = (ch: NotificationChannelItem) => {
    setEditingChannel(ch);
    setChName(ch.name);
    setChType(ch.channelType);
    setChEnabled(ch.enabled);
    // Never pre-populate secret or masked fields (e.g. URLs masked with `****`) — leave empty to preserve existing encrypted value on PATCH
    const nonSecretDefaults: Record<string, string> = {};
    for (const field of CHANNEL_FIELDS[ch.channelType] ?? []) {
      if (!field.secret) {
        const val = ch.configMasked[field.key];
        if (typeof val === 'string') {
          if (!val.includes('****')) {
            nonSecretDefaults[field.key] = val;
          }
        } else if (typeof val === 'number') {
          nonSecretDefaults[field.key] = String(val);
        } else if (Array.isArray(val)) {
          const safeItems = val.filter((item) => typeof item !== 'string' || !item.includes('****'));
          if (safeItems.length > 0) {
            nonSecretDefaults[field.key] = safeItems.join(', ');
          }
        }
      }
    }
    setChConfig(nonSecretDefaults);
    setChannelModalError(null);
    setChannelModalOpen(true);
  };

  const handleSaveChannel = async () => {
    if (!chName.trim()) {
      setChannelModalError('请填写渠道名称。');
      return;
    }
    setSaving(true);
    setChannelModalError(null);
    setNotice(null);

    const payloadConfig: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(chConfig)) {
      const trimmed = v.trim();
      if (trimmed.length === 0) continue;
      if (k === 'to') {
        payloadConfig[k] = trimmed
          .split(/[,，]+/)
          .map((e) => e.trim())
          .filter(Boolean);
      } else {
        payloadConfig[k] = trimmed;
      }
    }

    try {
      if (editingChannel) {
        await api.notifications.updateChannel(editingChannel.id, {
          name: chName.trim(),
          enabled: chEnabled,
          ...(Object.keys(payloadConfig).length > 0 ? { config: payloadConfig } : {}),
        });
        setNotice({ tone: 'success', text: `通知渠道「${chName}」已更新。` });
      } else {
        await api.notifications.createChannel({
          name: chName.trim(),
          channelType: chType,
          enabled: chEnabled,
          config: payloadConfig,
        });
        setNotice({ tone: 'success', text: `通知渠道「${chName}」已加密保存。` });
      }
      setChannelModalOpen(false);
      await loadAll();
    } catch (err) {
      setChannelModalError(err instanceof ApiClientError ? err.message : '保存通知渠道失败');
    } finally {
      setSaving(false);
    }
  };

  const handleTestChannel = async (ch: NotificationChannelItem) => {
    setTestingId(ch.id);
    setNotice(null);
    try {
      const res = await api.notifications.testChannel(ch.id, {
        title: 'NodeCheck 测试通知',
        content: `这是一条来自 NodeCheck 管理台的测试消息（渠道：${ch.name}）。`,
      });
      if (res.delivery.ok) {
        setNotice({
          tone: 'success',
          text: `渠道「${ch.name}」测试发送成功（已送达 ${res.delivery.chunksSent} 片，HTTP ${res.delivery.httpStatus ?? 200}）。`,
        });
      } else {
        setNotice({
          tone: 'danger',
          text: `渠道「${ch.name}」测试发送失败：${res.delivery.errorMessage ?? res.delivery.errorCode ?? '未知错误'}`,
        });
      }
      await loadAll();
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '测试发送请求失败',
      });
    } finally {
      setTestingId(null);
    }
  };

  const handleDeleteChannel = async (ch: NotificationChannelItem) => {
    if (!window.confirm(`确认删除通知渠道「${ch.name}」吗？`)) return;
    try {
      await api.notifications.removeChannel(ch.id);
      await loadAll();
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '删除通知渠道失败',
      });
    }
  };

  // Policy Handlers
  const openCreatePolicy = () => {
    setEditingPolicy(null);
    setPolName('');
    setPolChannelIds(channels.filter((c) => c.enabled).map((c) => c.id));
    setPolContentMode('abnormal_only');
    setPolAggregationMode('batch_summary');
    setPolTriggerMode('incident_and_recovery');
    setPolCooldownMin(60);
    setPolRepeatHr(0);
    setPolSystemAlerts(true);
    setPolQuietEnabled(false);
    setPolQuietStart('23:00');
    setPolQuietEnd('07:30');
    setPolQuietTz('Asia/Shanghai');
    setPolMorningDigest(true);
    setPolicyModalError(null);
    setPolicyModalOpen(true);
  };

  const openEditPolicy = (pol: NotificationPolicyItem) => {
    setEditingPolicy(pol);
    setPolName(pol.name);
    setPolChannelIds(pol.channelIds);
    setPolContentMode(pol.contentMode);
    setPolAggregationMode(pol.aggregationMode);
    setPolTriggerMode(pol.triggerMode);
    setPolCooldownMin(pol.cooldownMin);
    setPolRepeatHr(pol.repeatIntervalHr);
    setPolSystemAlerts(pol.systemAlertsEnabled);
    setPolQuietEnabled(Boolean(pol.quietHours?.enabled));
    setPolQuietStart(pol.quietHours?.start ?? '23:00');
    setPolQuietEnd(pol.quietHours?.end ?? '07:30');
    setPolQuietTz(pol.quietHours?.timezone ?? 'Asia/Shanghai');
    setPolMorningDigest(pol.quietHours?.morningDigest ?? true);
    setPolicyModalError(null);
    setPolicyModalOpen(true);
  };

  const handleSavePolicy = async () => {
    if (!polName.trim()) {
      setPolicyModalError('请填写通知策略名称。');
      return;
    }
    setSaving(true);
    setPolicyModalError(null);
    setNotice(null);

    const payload = {
      name: polName.trim(),
      channelIds: polChannelIds,
      contentMode: polContentMode,
      aggregationMode: polAggregationMode,
      triggerMode: polTriggerMode,
      cooldownMin: Math.max(0, Math.round(polCooldownMin)),
      repeatIntervalHr: Math.max(0, Math.round(polRepeatHr)),
      systemAlertsEnabled: polSystemAlerts,
      quietHours: polQuietEnabled
        ? {
            enabled: true,
            start: polQuietStart,
            end: polQuietEnd,
            timezone: polQuietTz,
            morningDigest: polMorningDigest,
          }
        : null,
    };

    try {
      if (editingPolicy) {
        await api.notifications.updatePolicy(editingPolicy.id, payload);
        setNotice({ tone: 'success', text: `通知策略「${payload.name}」已更新。` });
      } else {
        await api.notifications.createPolicy(payload);
        setNotice({ tone: 'success', text: `通知策略「${payload.name}」已创建。` });
      }
      setPolicyModalOpen(false);
      await loadAll();
    } catch (err) {
      setPolicyModalError(err instanceof ApiClientError ? err.message : '保存通知策略失败');
    } finally {
      setSaving(false);
    }
  };

  const handleDeletePolicy = async (pol: NotificationPolicyItem) => {
    if (!window.confirm(`确认删除通知策略「${pol.name}」吗？`)) return;
    try {
      await api.notifications.removePolicy(pol.id);
      await loadAll();
    } catch (err) {
      setNotice({
        tone: 'danger',
        text: err instanceof ApiClientError ? err.message : '删除策略失败',
      });
    }
  };

  const channelNameMap = new Map(channels.map((c) => [c.id, c.name]));

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-[#0F172A]">通知渠道与三维策略</h1>
          <p className="text-xs text-slate-500 mt-0.5">
            凭据 AES-256-GCM 加密存储 · 内容 × 聚合 × 触发三维正交策略 · 冷却与夜间免打扰
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Tabs
            value={activeTab}
            onChange={setActiveTab}
            options={[
              { value: 'channels', label: '通知渠道', count: channels.length },
              { value: 'policies', label: '三维策略', count: policies.length },
              { value: 'logs', label: '发送日志', count: logs.length },
            ]}
          />
          {activeTab === 'channels' ? (
            <Button variant="primary" size="sm" onClick={openCreateChannel}>
              <Plus className="h-3.5 w-3.5" />
              新增渠道
            </Button>
          ) : activeTab === 'policies' ? (
            <Button variant="primary" size="sm" onClick={openCreatePolicy}>
              <Plus className="h-3.5 w-3.5" />
              新建策略
            </Button>
          ) : (
            <Button variant="outline" size="sm" onClick={() => void loadAll()}>
              <RefreshCw className="h-3.5 w-3.5" />
              刷新日志
            </Button>
          )}
        </div>
      </div>

      {notice ? <AlertBanner tone={notice.tone}>{notice.text}</AlertBanner> : null}

      {/* Channels Tab */}
      {activeTab === 'channels' ? (
        <Card>
          <CardContent className="p-0">
            {loading && channels.length === 0 ? (
              <div className="p-10 text-center text-xs text-slate-500">正在加载通知渠道...</div>
            ) : channels.length === 0 ? (
              <div className="p-6">
                <EmptyState
                  title="尚未配置通知渠道"
                  description="支持 Telegram、飞书、企业微信、PushPlus、Cloudflare Email / Resend / Brevo 与通用 Webhook。"
                  action={
                    <Button variant="primary" size="sm" onClick={openCreateChannel}>
                      <Bell className="h-3.5 w-3.5" />
                      添加第一个渠道
                    </Button>
                  }
                />
              </div>
            ) : (
              <div className="divide-y divide-slate-100">
                {channels.map((ch) => (
                  <div
                    key={ch.id}
                    className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-semibold text-[#0F172A]">{ch.name}</span>
                        <Badge tone="cobalt">
                          {CHANNEL_TYPE_LABELS[ch.channelType] ?? ch.channelType}
                        </Badge>
                        <Badge tone={ch.enabled ? 'emerald' : 'neutral'}>
                          {ch.enabled ? '已启用' : '已停用'}
                        </Badge>
                        {ch.hasSecret ? (
                          <Badge tone="neutral">
                            <Lock className="h-3 w-3" />
                            凭据已加密掩码
                          </Badge>
                        ) : null}
                      </div>
                      <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-[11px] font-mono-code text-slate-500">
                        {Object.entries(ch.configMasked).map(([k, v]) => (
                          <span key={k}>
                            {k}: {typeof v === 'string' ? v : JSON.stringify(v)}
                          </span>
                        ))}
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <Button
                        variant="outline"
                        size="xs"
                        disabled={testingId === ch.id}
                        onClick={() => void handleTestChannel(ch)}
                      >
                        <Send className="h-3.5 w-3.5" />
                        {testingId === ch.id ? '发送中...' : '测试发送'}
                      </Button>
                      <Button
                        variant="ghost"
                        size="xs"
                        aria-label={`编辑渠道 ${ch.name}`}
                        onClick={() => openEditChannel(ch)}
                      >
                        <Edit2 className="h-3.5 w-3.5" />
                      </Button>
                      <Button
                        variant="ghost"
                        size="xs"
                        aria-label={`删除渠道 ${ch.name}`}
                        className="text-rose-600"
                        onClick={() => void handleDeleteChannel(ch)}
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
      ) : null}

      {/* Policies Tab */}
      {activeTab === 'policies' ? (
        <div className="space-y-3">
          {policies.length === 0 ? (
            <EmptyState
              title="尚未创建通知策略"
              description="通过「内容 × 聚合 × 触发」三维正交组合精确控制告警降噪。"
              action={
                <Button variant="primary" size="sm" onClick={openCreatePolicy}>
                  <Plus className="h-3.5 w-3.5" />
                  创建默认告警策略
                </Button>
              }
            />
          ) : (
            policies.map((pol) => (
              <Card key={pol.id}>
                <CardContent className="p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-[#0F172A]">{pol.name}</span>
                      <Badge tone="cobalt">
                        {pol.contentMode === 'abnormal_only' ? '仅异常节点（无异常静默）' : '全量节点摘要'}
                      </Badge>
                      <Badge tone="neutral">
                        {pol.aggregationMode === 'batch_summary' ? '按批次汇总' : '逐节点推送'}
                      </Badge>
                      <Badge tone="emerald">
                        {pol.triggerMode === 'every_run'
                          ? '每轮触发'
                          : pol.triggerMode === 'state_change_only'
                            ? '仅状态变化'
                            : '故障 + 恢复'}
                      </Badge>
                    </div>
                    <div className="text-xs text-slate-600 tabular-nums">
                      同故障冷却 {pol.cooldownMin} 分钟 · 持续提醒间隔{' '}
                      {pol.repeatIntervalHr > 0 ? `${pol.repeatIntervalHr} 小时` : '关闭'} · 绑定渠道{' '}
                      {pol.channelIds.length} 个
                      {pol.quietHours?.enabled
                        ? ` · 免打扰 ${pol.quietHours.start}–${pol.quietHours.end} (${pol.quietHours.timezone})`
                        : ''}
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    <Button variant="outline" size="xs" onClick={() => openEditPolicy(pol)}>
                      <Edit2 className="h-3.5 w-3.5" />
                      编辑
                    </Button>
                    <Button
                      variant="ghost"
                      size="xs"
                      className="text-rose-600"
                      onClick={() => void handleDeletePolicy(pol)}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </CardContent>
              </Card>
            ))
          )}
        </div>
      ) : null}

      {/* Delivery Logs Tab */}
      {activeTab === 'logs' ? (
        <div className="space-y-3">
          <div className="flex items-center gap-2">
            <Select
              aria-label="按发送状态筛选"
              value={logStatusFilter}
              onChange={(e) => setLogStatusFilter(e.target.value)}
              className="w-44"
            >
              <option value="">全部发送状态</option>
              <option value="sent">发送成功（sent）</option>
              <option value="failed">发送失败（failed）</option>
              <option value="suppressed">全部降噪抑制（suppressed）</option>
              <option value="suppressed_cooldown">冷却期抑制（suppressed_cooldown）</option>
              <option value="suppressed_quiet">静默时段抑制（suppressed_quiet）</option>
            </Select>
          </div>
          <Card>
            <CardContent className="p-0 overflow-x-auto">
              {logs.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-500">暂无发送记录</div>
              ) : (
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-50 border-b border-[#E2E8F0] text-slate-500">
                    <tr>
                      <th className="px-3.5 py-2 font-medium">时间</th>
                      <th className="px-3.5 py-2 font-medium">渠道</th>
                      <th className="px-3.5 py-2 font-medium">告警类型</th>
                      <th className="px-3.5 py-2 font-medium">状态</th>
                      <th className="px-3.5 py-2 font-medium">尝试次数</th>
                      <th className="px-3.5 py-2 font-medium">错误详情</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 tabular-nums">
                    {logs.map((log) => (
                      <tr key={log.id}>
                        <td className="px-3.5 py-2 text-slate-600 whitespace-nowrap">
                          {formatDateTime(log.sentAt)}
                        </td>
                        <td className="px-3.5 py-2 font-medium text-[#0F172A]">
                          {channelNameMap.get(log.channelId) ?? log.channelId}
                        </td>
                        <td className="px-3.5 py-2 font-mono-code text-[11px]">{log.alertType}</td>
                        <td className="px-3.5 py-2">
                          <Badge
                            tone={
                              log.status === 'sent'
                                ? 'emerald'
                                : log.status === 'failed'
                                  ? 'rose'
                                  : 'amber'
                            }
                          >
                            {log.status}
                          </Badge>
                        </td>
                        <td className="px-3.5 py-2">{log.attempts}</td>
                        <td className="px-3.5 py-2 text-rose-600 max-w-[260px] truncate">
                          {log.errorMessage ?? '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </CardContent>
          </Card>
        </div>
      ) : null}

      {/* Channel Create/Edit Modal */}
      <Modal
        open={channelModalOpen}
        onClose={() => {
          setChannelModalError(null);
          setChannelModalOpen(false);
        }}
        title={editingChannel ? `编辑渠道：${editingChannel.name}` : '新增通知渠道'}
        subtitle="敏感 Token / Webhook 密钥采用 AES-256-GCM 加密，保存后界面仅展示掩码"
        footer={
          <>
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                setChannelModalError(null);
                setChannelModalOpen(false);
              }}
            >
              取消
            </Button>
            <Button variant="primary" size="sm" onClick={handleSaveChannel} disabled={saving}>
              {saving ? '保存中...' : '保存渠道'}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          {channelModalError ? <AlertBanner tone="danger">{channelModalError}</AlertBanner> : null}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            <div>
              <label htmlFor="ch-name" className="block text-xs font-medium text-slate-700 mb-1">
                渠道名称
              </label>
              <Input
                id="ch-name"
                value={chName}
                onChange={(e) => setChName(e.target.value)}
                placeholder="例如：运维 Telegram 群"
              />
            </div>
            <div>
              <label htmlFor="ch-type" className="block text-xs font-medium text-slate-700 mb-1">
                渠道类型
              </label>
              <Select
                id="ch-type"
                value={chType}
                disabled={Boolean(editingChannel)}
                onChange={(e) => {
                  setChType(e.target.value);
                  setChConfig({});
                }}
              >
                {CHANNEL_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {CHANNEL_TYPE_LABELS[t]}
                  </option>
                ))}
              </Select>
            </div>
          </div>

          {(CHANNEL_FIELDS[chType] ?? []).map((field) => (
            <div key={field.key}>
              <label
                htmlFor={`ch-cfg-${field.key}`}
                className="block text-xs font-medium text-slate-700 mb-1"
              >
                {field.label}
                {editingChannel && field.secret ? '（留空保持原配置不变）' : ''}
              </label>
              {field.multiline ? (
                <Textarea
                  id={`ch-cfg-${field.key}`}
                  rows={3}
                  value={chConfig[field.key] ?? ''}
                  onChange={(e) => setChConfig((c) => ({ ...c, [field.key]: e.target.value }))}
                  placeholder={field.placeholder}
                  className="font-mono-code text-xs"
                />
              ) : (
                <Input
                  id={`ch-cfg-${field.key}`}
                  type={field.secret ? 'password' : 'text'}
                  value={chConfig[field.key] ?? ''}
                  onChange={(e) => setChConfig((c) => ({ ...c, [field.key]: e.target.value }))}
                  placeholder={field.placeholder}
                  className="font-mono-code text-xs"
                />
              )}
            </div>
          ))}

          <Switch
            id="ch-enabled"
            checked={chEnabled}
            onChange={setChEnabled}
            label="启用该通知渠道"
          />
        </div>
      </Modal>

      {/* Policy 3D Editor Modal */}
      <Modal
        open={policyModalOpen}
        onClose={() => {
          setPolicyModalError(null);
          setPolicyModalOpen(false);
        }}
        title={editingPolicy ? `编辑通知策略：${editingPolicy.name}` : '新建三维通知策略'}
        widthClass="max-w-2xl"
        footer={
          <>
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                setPolicyModalError(null);
                setPolicyModalOpen(false);
              }}
            >
              取消
            </Button>
            <Button variant="primary" size="sm" onClick={handleSavePolicy} disabled={saving}>
              {saving ? '保存中...' : '保存策略'}
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          {policyModalError ? <AlertBanner tone="danger">{policyModalError}</AlertBanner> : null}
          <div>
            <label htmlFor="pol-name" className="block text-xs font-medium text-slate-700 mb-1">
              策略名称
            </label>
            <Input
              id="pol-name"
              value={polName}
              onChange={(e) => setPolName(e.target.value)}
              placeholder="例如：生产故障汇总告警"
            />
          </div>

          {/* 3D Orthogonal Matrix */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label htmlFor="pol-content" className="block text-xs font-medium text-slate-700 mb-1">
                内容维度（contentMode）
              </label>
              <Select
                id="pol-content"
                value={polContentMode}
                onChange={(e) => setPolContentMode(e.target.value as 'abnormal_only' | 'all_nodes')}
              >
                <option value="abnormal_only">仅异常节点（abnormal_only）</option>
                <option value="all_nodes">全部节点报告（all_nodes）</option>
              </Select>
            </div>
            <div>
              <label htmlFor="pol-agg" className="block text-xs font-medium text-slate-700 mb-1">
                聚合维度（aggregationMode）
              </label>
              <Select
                id="pol-agg"
                value={polAggregationMode}
                onChange={(e) =>
                  setPolAggregationMode(e.target.value as 'batch_summary' | 'per_node')
                }
              >
                <option value="batch_summary">按批次汇总（推荐）</option>
                <option value="per_node">按节点逐条发送</option>
              </Select>
            </div>
            <div>
              <label htmlFor="pol-trigger" className="block text-xs font-medium text-slate-700 mb-1">
                触发维度（triggerMode）
              </label>
              <Select
                id="pol-trigger"
                value={polTriggerMode}
                onChange={(e) =>
                  setPolTriggerMode(
                    e.target.value as 'every_run' | 'state_change_only' | 'incident_and_recovery',
                  )
                }
              >
                <option value="incident_and_recovery">故障告警 + 恢复通知</option>
                <option value="state_change_only">仅状态切换时触发</option>
                <option value="every_run">每轮检测结束后触发</option>
              </Select>
            </div>
          </div>

          {polContentMode === 'abnormal_only' ? (
            <AlertBanner tone="info">
              <div className="flex items-start gap-1.5">
                <Info className="h-3.5 w-3.5 shrink-0 mt-0.5" />
                <span>
                  <strong>无异常静默说明：</strong>
                  当前内容维度选择了「仅异常节点」。当本轮所有节点全部健康时，系统默认静默不发送任何通知（避免正常巡检打扰）；如需每轮必达报告请切换为「全部节点报告」。
                </span>
              </div>
            </AlertBanner>
          ) : null}

          {/* Target Channels */}
          <div>
            <div className="text-xs font-medium text-slate-700 mb-1.5">推送渠道</div>
            {channels.length === 0 ? (
              <div className="text-xs text-slate-400">暂无可用渠道，请先在「通知渠道」添加。</div>
            ) : (
              <div className="flex flex-wrap gap-2">
                {channels.map((ch) => {
                  const checked = polChannelIds.includes(ch.id);
                  return (
                    <button
                      key={ch.id}
                      type="button"
                      onClick={() =>
                        setPolChannelIds((prev) =>
                          checked ? prev.filter((id) => id !== ch.id) : [...prev, ch.id],
                        )
                      }
                      className={`rounded-md border px-2.5 py-1 text-xs font-medium cursor-pointer ${
                        checked
                          ? 'border-[#1D4ED8] bg-blue-50 text-[#1D4ED8]'
                          : 'border-[#E2E8F0] bg-white text-slate-600'
                      }`}
                    >
                      {ch.name}
                    </button>
                  );
                })}
              </div>
            )}
          </div>

          {/* Anti-noise: cooldown, repeat & quiet hours */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label htmlFor="pol-cooldown" className="block text-xs font-medium text-slate-700 mb-1">
                单节点同故障冷却（分钟）
              </label>
              <Input
                id="pol-cooldown"
                type="number"
                min={0}
                max={10080}
                value={polCooldownMin}
                onChange={(e) => setPolCooldownMin(Number(e.target.value) || 0)}
                className="tabular-nums"
              />
            </div>
            <div>
              <label htmlFor="pol-repeat" className="block text-xs font-medium text-slate-700 mb-1">
                持续故障定期间隔提醒（小时，0 关闭）
              </label>
              <Input
                id="pol-repeat"
                type="number"
                min={0}
                max={720}
                value={polRepeatHr}
                onChange={(e) => setPolRepeatHr(Number(e.target.value) || 0)}
                className="tabular-nums"
              />
            </div>
          </div>

          <div className="rounded-md border border-[#E2E8F0] bg-slate-50/70 p-3 space-y-2.5">
            <Switch
              id="pol-quiet-enabled"
              checked={polQuietEnabled}
              onChange={setPolQuietEnabled}
              label="启用夜间免打扰时段"
            />
            {polQuietEnabled ? (
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 pt-1">
                <div>
                  <label htmlFor="pol-quiet-start" className="block text-xs text-slate-600 mb-1">
                    开始（HH:MM）
                  </label>
                  <Input
                    id="pol-quiet-start"
                    value={polQuietStart}
                    onChange={(e) => setPolQuietStart(e.target.value)}
                    placeholder="23:00"
                    className="font-mono-code"
                  />
                </div>
                <div>
                  <label htmlFor="pol-quiet-end" className="block text-xs text-slate-600 mb-1">
                    结束（HH:MM）
                  </label>
                  <Input
                    id="pol-quiet-end"
                    value={polQuietEnd}
                    onChange={(e) => setPolQuietEnd(e.target.value)}
                    placeholder="07:30"
                    className="font-mono-code"
                  />
                </div>
                <div>
                  <label htmlFor="pol-quiet-tz" className="block text-xs text-slate-600 mb-1">
                    时区
                  </label>
                  <Select
                    id="pol-quiet-tz"
                    value={polQuietTz}
                    onChange={(e) => setPolQuietTz(e.target.value)}
                  >
                    {COMMON_TIMEZONES.map((tz) => (
                      <option key={tz} value={tz}>
                        {tz}
                      </option>
                    ))}
                  </Select>
                </div>
                <div className="sm:col-span-3">
                  <Switch
                    id="pol-morning-digest"
                    checked={polMorningDigest}
                    onChange={setPolMorningDigest}
                    label="免打扰结束后发送早间汇总"
                  />
                </div>
              </div>
            ) : null}
          </div>

          <Switch
            id="pol-system-alerts"
            checked={polSystemAlerts}
            onChange={setPolSystemAlerts}
            label="启用系统异常独立告警（供应商熔断 / 日预算耗尽 / CF 配额 > 85%）"
          />
        </div>
      </Modal>
    </div>
  );
}
