export type SettingsSection = 'providers' | 'runtime' | 'ipv6' | 'security' | 'backup';

export interface SettingsSubItem {
  section: SettingsSection;
  path: `/settings/${SettingsSection}`;
  label: string;
  title: string;
  description: string;
}

export const SETTINGS_SUB_ITEMS: readonly SettingsSubItem[] = [
  {
    section: 'providers',
    path: '/settings/providers',
    label: '探针与集群',
    title: '探针与集群管理',
    description: '管理探针供应商账号、宝塔多选城市测试节点及自建轻量探针集群',
  },
  {
    section: 'runtime',
    path: '/settings/runtime',
    label: '运行与保留',
    title: '运行参数与数据保留',
    description: '配置全局默认时区、轮询间隔、分片大小、省队列模式、观测明细保留期限与配额阈值',
  },
  {
    section: 'ipv6',
    path: '/settings/ipv6',
    label: '网络与诊断',
    title: 'IPv6 双栈策略与被墙诊断',
    description: '配置默认双栈策略、全局辅助诊断端口、IPv6 备用回退供应商及 Worker DoH 协议识别信息',
  },
  {
    section: 'security',
    path: '/settings/security',
    label: '安全与访问',
    title: '安全与访问控制',
    description: '修改管理员登录密码、配置 Cloudflare Access 鉴权策略并检测系统版本更新',
  },
  {
    section: 'backup',
    path: '/settings/backup',
    label: '备份与恢复',
    title: '脱敏配置备份与恢复',
    description: '导出自动脱敏的系统配置与节点计划清单 JSON，或从备份文件快速恢复',
  },
] as const;

export function resolveSettingsSection(pathname: string): SettingsSection {
  const match = /^\/settings\/([^/?#]+)/.exec(pathname);
  const candidate = match?.[1];
  if (
    candidate === 'providers' ||
    candidate === 'runtime' ||
    candidate === 'ipv6' ||
    candidate === 'security' ||
    candidate === 'backup'
  ) {
    return candidate;
  }
  return 'providers';
}
