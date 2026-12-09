import type {
  CheckType,
  NodeStatus,
  ProbeGroup,
  ProviderType,
  TrafficLightStatus,
} from '@nodecheck/shared';
import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';

export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs));
}

export interface NodeStatusMeta {
  status: NodeStatus;
  label: string;
  shortLabel: string;
  description: string;
  badgeClass: string;
  dotClass: string;
  barClass: string;
  borderAccentClass: string;
}

export const NODE_STATUS_ORDER: readonly NodeStatus[] = [
  'healthy',
  'partial_degraded',
  'suspected_cross_border_restricted',
  'endpoint_unreachable',
  'check_error_indeterminate',
  'unsupported_protocol',
] as const;

export const NODE_STATUS_META: Record<NodeStatus, NodeStatusMeta> = {
  healthy: {
    status: 'healthy',
    label: '正常',
    shortLabel: '正常',
    description: '境内外 TCP 探测均稳定达标',
    badgeClass: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    dotClass: 'bg-emerald-500',
    barClass: 'bg-emerald-500',
    borderAccentClass: 'border-l-emerald-500',
  },
  partial_degraded: {
    status: 'partial_degraded',
    label: '部分线路异常',
    shortLabel: '部分异常',
    description: '单个运营商或局部地区出现丢包/不可达',
    badgeClass: 'bg-amber-50 text-amber-800 border-amber-200',
    dotClass: 'bg-amber-500',
    barClass: 'bg-amber-500',
    borderAccentClass: 'border-l-amber-500',
  },
  suspected_cross_border_restricted: {
    status: 'suspected_cross_border_restricted',
    label: '疑似跨境访问受限',
    shortLabel: '疑似跨境受限',
    description: '国内多运营商 TCP 失败，但海外对照可达',
    badgeClass: 'bg-orange-50 text-orange-800 border-orange-200',
    dotClass: 'bg-orange-500',
    barClass: 'bg-orange-500',
    borderAccentClass: 'border-l-orange-500',
  },
  endpoint_unreachable: {
    status: 'endpoint_unreachable',
    label: '端点连接失败',
    shortLabel: '端点失败',
    description: '境内外多数探针均无法建立 TCP 连接',
    badgeClass: 'bg-rose-50 text-rose-700 border-rose-200',
    dotClass: 'bg-rose-500',
    barClass: 'bg-rose-500',
    borderAccentClass: 'border-l-rose-500',
  },
  check_error_indeterminate: {
    status: 'check_error_indeterminate',
    label: '检测异常/无法判断',
    shortLabel: '无法判断',
    description: '探针样本不足、对照失败或供应商 API 异常',
    badgeClass: 'bg-slate-100 text-slate-700 border-slate-300',
    dotClass: 'bg-slate-500',
    barClass: 'bg-slate-400',
    borderAccentClass: 'border-l-slate-400',
  },
  unsupported_protocol: {
    status: 'unsupported_protocol',
    label: '暂不支持',
    shortLabel: '暂不支持',
    description: 'UDP 类协议暂不支持直接 TCP 端口探活',
    badgeClass: 'bg-violet-50 text-violet-700 border-violet-200',
    dotClass: 'bg-violet-500',
    barClass: 'bg-violet-500',
    borderAccentClass: 'border-l-violet-500',
  },
};

export function getNodeStatusMeta(status: string | null | undefined): NodeStatusMeta {
  if (status && status in NODE_STATUS_META) {
    return NODE_STATUS_META[status as NodeStatus];
  }
  return NODE_STATUS_META.check_error_indeterminate;
}

export const TRAFFIC_LIGHT_META: Record<
  TrafficLightStatus,
  {
    label: string;
    shortLabel: string;
    badgeClass: string;
    barClass: string;
    textClass: string;
  }
> = {
  green: {
    label: '安全（绿灯）',
    shortLabel: '绿灯',
    badgeClass: 'bg-emerald-50 text-emerald-700 border-emerald-200',
    barClass: 'bg-emerald-500',
    textClass: 'text-emerald-700',
  },
  yellow: {
    label: '预警（黄灯）',
    shortLabel: '黄灯',
    badgeClass: 'bg-amber-50 text-amber-800 border-amber-200',
    barClass: 'bg-amber-500',
    textClass: 'text-amber-700',
  },
  red: {
    label: '超限风险（红灯）',
    shortLabel: '红灯',
    badgeClass: 'bg-rose-50 text-rose-700 border-rose-200',
    barClass: 'bg-rose-500',
    textClass: 'text-rose-700',
  },
};

export const PROBE_GROUP_LABELS: Record<ProbeGroup, string> = {
  cn_ct: '国内电信',
  cn_cu: '国内联通',
  cn_cm: '国内移动',
  overseas: '海外',
  other: '其他',
};

export const CHECK_TYPE_LABELS: Record<CheckType, string> = {
  tcping: 'TCP Ping',
  icmp_ping: 'ICMP Ping',
  dns: 'DNS 解析',
  tls_sni: 'TLS SNI 握手',
};

export const PROVIDER_TYPE_LABELS: Record<ProviderType, string> = {
  globalping: 'Globalping（免费限频）',
  self_hosted: '自建探针集群（零 API 费）',
  bt_probe: '宝塔拨测（按次计费）',
  tcptest: 'TCPTest（按次计费）',
};

export const CHANNEL_TYPE_LABELS: Record<string, string> = {
  telegram: 'Telegram Bot',
  feishu: '飞书 Webhook',
  wecom: '企业微信 Webhook',
  pushplus: 'PushPlus',
  email_cf: '邮件（Cloudflare Email）',
  email_resend: '邮件（Resend API）',
  email_brevo: '邮件（Brevo API）',
  webhook: '通用 Webhook',
  apprise: 'Apprise API',
};

export const COMMON_TIMEZONES: readonly string[] = [
  'Asia/Shanghai',
  'Asia/Hong_Kong',
  'Asia/Taipei',
  'Asia/Tokyo',
  'Asia/Singapore',
  'UTC',
  'America/Los_Angeles',
  'America/New_York',
  'Europe/London',
  'Europe/Berlin',
] as const;

export function formatDateTime(ts: number | string | null | undefined, timeZone?: string): string {
  if (ts === null || ts === undefined || ts === '') return '—';
  const date = typeof ts === 'number' ? new Date(ts) : new Date(ts);
  if (Number.isNaN(date.getTime())) return '—';
  try {
    return new Intl.DateTimeFormat('zh-CN', {
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
      ...(timeZone ? { timeZone } : {}),
    }).format(date);
  } catch {
    return date.toISOString();
  }
}

export function formatRelativeTime(ts: number | null | undefined): string {
  if (!ts) return '从未';
  const diffSec = Math.round((Date.now() - ts) / 1000);
  if (diffSec < 0) {
    const abs = Math.abs(diffSec);
    if (abs < 60) return `${abs} 秒后`;
    if (abs < 3600) return `${Math.floor(abs / 60)} 分钟后`;
    if (abs < 86400) return `${Math.floor(abs / 3600)} 小时后`;
    return `${Math.floor(abs / 86400)} 天后`;
  }
  if (diffSec < 60) return `${diffSec} 秒前`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)} 分钟前`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)} 小时前`;
  return `${Math.floor(diffSec / 86400)} 天前`;
}

export function formatNumber(n: number | null | undefined, digits = 0): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return '—';
  return n.toLocaleString('zh-CN', {
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
  });
}

export function formatPercent(n: number | null | undefined, digits = 1): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return '—';
  return `${n.toFixed(digits)}%`;
}

/**
 * Lightweight client-side estimator of daily runs for a 5-field cron expression
 * (used for live cost delta preview while editing a plan).
 */
export function estimateCronRunsPerDay(cronExpr: string): number {
  const parts = cronExpr.trim().split(/\s+/);
  if (parts.length !== 5) return 12;
  const [minPart, hourPart, domPart, , dowPart] = parts as [
    string,
    string,
    string,
    string,
    string,
  ];

  const countField = (field: string, total: number): number => {
    if (field === '*') return total;
    const stepMatch = /^\*\/(\d+)$/.exec(field);
    if (stepMatch) {
      const step = Math.max(1, Number.parseInt(stepMatch[1]!, 10));
      return Math.max(1, Math.ceil(total / step));
    }
    const segments = field.split(',').filter(Boolean);
    let count = 0;
    for (const seg of segments) {
      const rangeStep = /^(\d+)-(\d+)(?:\/(\d+))?$/.exec(seg);
      if (rangeStep) {
        const start = Number.parseInt(rangeStep[1]!, 10);
        const end = Number.parseInt(rangeStep[2]!, 10);
        const step = rangeStep[3] ? Math.max(1, Number.parseInt(rangeStep[3], 10)) : 1;
        if (end >= start) {
          count += Math.floor((end - start) / step) + 1;
        }
      } else {
        count += 1;
      }
    }
    return Math.max(1, Math.min(total, count));
  };

  const minsPerHour = countField(minPart, 60);
  const hoursPerDay = countField(hourPart, 24);
  let runsPerDay = minsPerHour * hoursPerDay;

  if (dowPart !== '*') {
    const daysPerWeek = countField(dowPart, 7);
    runsPerDay = (runsPerDay * daysPerWeek) / 7;
  } else if (domPart !== '*') {
    const daysPerMonth = countField(domPart, 30);
    runsPerDay = (runsPerDay * daysPerMonth) / 30;
  }

  return Math.max(0.03, Math.min(1440, Math.round(runsPerDay * 100) / 100));
}
