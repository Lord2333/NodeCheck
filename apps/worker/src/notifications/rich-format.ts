import { APP_VERSION, type NodeStatus } from '@nodecheck/shared';
import type { NotificationMessage } from './channels';

export interface NotificationQuotaProviderUsage {
  providerAccountId?: string;
  providerName: string;
  providerType: string;
  costUnits: number;
  taskCount: number;
}

export interface NotificationQuotaSummary {
  totalCostUnits: number;
  totalTasks: number;
  byProvider: NotificationQuotaProviderUsage[];
  summaryText: string;
}

export interface NotificationAbnormalAnalysisItem {
  nodeDisplayName: string;
  ipProtocolLabel: string | null;
  status: NodeStatus;
  statusLabel: string;
  prevStatusLabel: string | null;
  gfwBlockScopeLabel: string | null;
  cnLatencySummary: string | null;
  avgRttMs: number | null;
  explanationText: string | null;
  remediationHint: string | null;
}

export interface NotificationNodeResultItem {
  nodeDisplayName: string;
  ipProtocolLabel: string | null;
  status: NodeStatus;
  statusLabel: string;
  prevStatusLabel: string | null;
  cnLatencySummary: string | null;
  avgRttMs: number | null;
  statusTransition: string | null;
}

export interface NotificationRichReport {
  kind: 'batch_summary' | 'per_node' | 'morning_digest' | 'system_alert' | 'test';
  headerTitle: string;
  severity: 'info' | 'warning' | 'critical';
  alertType: 'node_result' | 'recovery' | 'system_alert' | 'test';
  appVersion: string;
  planName: string | null;
  triggerLabel: string | null;
  batchId: string | null;
  testedAtMs: number;
  testedAtFormatted: string;
  timezone: string;
  durationSec: number | null;
  counts: {
    total: number;
    healthy: number;
    abnormal: number;
    gfwBlocked: number;
    unreachable: number;
    degraded: number;
    indeterminate: number;
    recovered: number;
  };
  quotaUsage: NotificationQuotaSummary | null;
  nodeResults: NotificationNodeResultItem[];
  abnormalAnalysis: NotificationAbnormalAnalysisItem[];
  plainSummary?: string | null;
}

const DEFAULT_TIMEZONE = 'Asia/Shanghai';
const TELEGRAM_HTML_MAX_CHARS = 4096;
const WECOM_MD_MAX_BYTES = 4096;
const FEISHU_MAX_NODE_ROWS = 25;
const FEISHU_MAX_ABNORMAL_ROWS = 12;
const FEISHU_MAX_EXPLANATION_CHARS = 500;
const FEISHU_CARD_MAX_BYTES = 28_500;

const TIMESTAMP_FORMATTER_CACHE = new Map<string, Intl.DateTimeFormat>();

const PROVIDER_TYPE_LABELS: Readonly<Record<string, string>> = {
  bt_probe: '宝塔拨测',
  globalping: 'Globalping',
  self_hosted: '自建探针',
  tcptest: 'TCPTest',
};

const TRIGGER_TYPE_LABELS: Readonly<Record<string, string>> = {
  scheduled: '定时巡检',
  schedule: '定时巡检',
  manual: '手动触发',
  manual_plan: '手动触发计划',
  manual_node: '手动单节点诊断',
  morning_digest: '静默时段早间汇总',
  system_alert: '系统监控告警',
  test: '通道连通性测试',
};

function utf8CodePointBytes(codePoint: number): number {
  if (codePoint <= 0x7f) return 1;
  if (codePoint <= 0x7ff) return 2;
  if (codePoint <= 0xffff) return 3;
  return 4;
}

function utf8ByteLength(text: string): number {
  let bytes = 0;
  for (let i = 0; i < text.length; i += 1) {
    const code = text.codePointAt(i)!;
    bytes += utf8CodePointBytes(code);
    if (code > 0xffff) {
      i += 1;
    }
  }
  return bytes;
}

export function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function collapseInlineWhitespace(text: string): string {
  return text.replace(/[\r\n]+/g, ' ').trim();
}

function escapeLarkMdInline(text: string): string {
  return collapseInlineWhitespace(text)
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\[/g, '&#91;')
    .replace(/\]/g, '&#93;')
    .replace(/`/g, "'")
    .replace(/\*/g, '\\*')
    .replace(/~/g, '\\~');
}

function escapeLarkMdBlock(text: string): string {
  return text
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\[/g, '&#91;')
    .replace(/\]/g, '&#93;')
    .replace(/`/g, "'")
    .replace(/\*/g, '\\*')
    .replace(/~/g, '\\~');
}

function escapeWeComInline(text: string): string {
  return collapseInlineWhitespace(text)
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\[/g, '&#91;')
    .replace(/\]/g, '&#93;')
    .replace(/`/g, "'")
    .replace(/\*/g, '\\*');
}

function escapeWeComText(text: string): string {
  return text
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function escapeStandardMdInline(text: string): string {
  return collapseInlineWhitespace(text)
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\|/g, '\\|');
}

function escapeStandardMdBlock(text: string): string {
  return text
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function truncateText(text: string, maxChars: number): string {
  if (text.length <= maxChars) {
    return text;
  }
  let end = Math.max(0, maxChars - 1);
  // Avoid slicing through a UTF-16 surrogate pair
  if (end > 0) {
    const code = text.charCodeAt(end - 1);
    if (code >= 0xd800 && code <= 0xdbff) {
      end -= 1;
    }
  }
  return `${text.slice(0, end)}…`;
}

function getTimestampFormatter(timezone: string): {
  formatter: Intl.DateTimeFormat;
  effectiveTz: string;
} {
  const tz = timezone.trim() || DEFAULT_TIMEZONE;
  const cached = TIMESTAMP_FORMATTER_CACHE.get(tz);
  if (cached) {
    return { formatter: cached, effectiveTz: tz };
  }
  try {
    const fmt = new Intl.DateTimeFormat('en-CA', {
      timeZone: tz,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hourCycle: 'h23',
    });
    TIMESTAMP_FORMATTER_CACHE.set(tz, fmt);
    return { formatter: fmt, effectiveTz: tz };
  } catch {
    if (tz !== 'UTC') {
      return getTimestampFormatter('UTC');
    }
    const fallback = new Intl.DateTimeFormat('en-CA', {
      timeZone: 'UTC',
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hourCycle: 'h23',
    });
    TIMESTAMP_FORMATTER_CACHE.set('UTC', fallback);
    return { formatter: fallback, effectiveTz: 'UTC' };
  }
}

/**
 * Formats a Unix epoch timestamp (ms) into `YYYY-MM-DD HH:mm:ss (Timezone)`,
 * falling back cleanly to `UTC` if the requested IANA timezone is invalid.
 */
export function formatRichTestTimestamp(ms: number, timezone = DEFAULT_TIMEZONE): string {
  const safeMs = Number.isFinite(ms) ? ms : Date.now();
  const { formatter, effectiveTz } = getTimestampFormatter(timezone);
  const parts = formatter.formatToParts(new Date(safeMs));
  let year = '1970';
  let month = '01';
  let day = '01';
  let hour = '00';
  let minute = '00';
  let second = '00';
  for (const part of parts) {
    if (part.type === 'year') year = part.value;
    else if (part.type === 'month') month = part.value;
    else if (part.type === 'day') day = part.value;
    else if (part.type === 'hour') hour = part.value === '24' ? '00' : part.value;
    else if (part.type === 'minute') minute = part.value;
    else if (part.type === 'second') second = part.value;
  }
  return `${year}-${month}-${day} ${hour}:${minute}:${second} (${effectiveTz})`;
}

export function formatProviderTypeLabel(providerType: string): string {
  const key = providerType.trim().toLowerCase();
  return PROVIDER_TYPE_LABELS[key] ?? (providerType.trim() || '未知供应商');
}

export function formatTriggerTypeLabel(triggerType: string | null | undefined): string | null {
  if (!triggerType) {
    return null;
  }
  const trimmed = triggerType.trim();
  if (!trimmed) {
    return null;
  }
  return TRIGGER_TYPE_LABELS[trimmed.toLowerCase()] ?? trimmed;
}

export function formatQuotaUsageSummary(
  quota: Omit<NotificationQuotaSummary, 'summaryText'>,
): string {
  const totalCostUnits = Math.max(0, Math.round(Number(quota.totalCostUnits) || 0));
  const totalTasks = Math.max(0, Math.round(Number(quota.totalTasks) || 0));
  const byProvider = quota.byProvider ?? [];

  if (totalTasks === 0 && totalCostUnits === 0) {
    return '0 额度';
  }

  const providerSegments = byProvider.map((p) => {
    const name = p.providerName.trim() || formatProviderTypeLabel(p.providerType);
    const cost = Math.max(0, Math.round(Number(p.costUnits) || 0));
    const tasks = Math.max(0, Math.round(Number(p.taskCount) || 0));
    const costLabel = cost > 0 ? `${cost} 额度` : '免费';
    return `${name} ${costLabel} / ${tasks} 任务`;
  });

  if (totalCostUnits === 0 && totalTasks > 0) {
    if (providerSegments.length > 0) {
      return `0 付费额度（共 ${totalTasks} 任务，均来自免费探针：${providerSegments.join(' · ')}）`;
    }
    return `0 付费额度（共 ${totalTasks} 任务，均来自免费探针）`;
  }

  if (providerSegments.length > 0) {
    return `共消耗 ${totalCostUnits} 额度（${providerSegments.join(' · ')}）`;
  }
  return `共消耗 ${totalCostUnits} 额度（共 ${totalTasks} 任务）`;
}

export function formatDurationLabel(durationSec: number | null): string | null {
  if (durationSec === null || !Number.isFinite(durationSec) || durationSec < 0) {
    return null;
  }
  const totalSec = Math.max(0, Math.round(durationSec));
  if (totalSec < 60) {
    return `${totalSec} 秒`;
  }
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  if (mins < 60) {
    return secs > 0 ? `${mins} 分 ${secs} 秒` : `${mins} 分`;
  }
  const hrs = Math.floor(mins / 60);
  const remMins = mins % 60;
  const parts = [`${hrs} 小时`];
  if (remMins > 0) parts.push(`${remMins} 分`);
  if (secs > 0) parts.push(`${secs} 秒`);
  return parts.join(' ');
}

function getNodeStatusEmoji(status: NodeStatus): string {
  switch (status) {
    case 'healthy':
      return '🟢';
    case 'gfw_blocked':
    case 'endpoint_unreachable':
      return '🔴';
    case 'partial_degraded':
      return '🟠';
    case 'check_error_indeterminate':
    case 'unsupported_protocol':
    default:
      return '⚪';
  }
}

type SemanticTheme = 'red' | 'orange' | 'green' | 'blue';

function resolveSemanticTheme(
  message: Pick<NotificationMessage, 'alertType' | 'severity' | 'richReport'>,
): SemanticTheme {
  const report = message.richReport;
  const alertType = report?.alertType ?? message.alertType;
  const severity = report?.severity ?? message.severity;

  if (alertType === 'test') {
    return 'blue';
  }
  if (alertType === 'recovery') {
    return 'green';
  }
  if (severity === 'critical') {
    return 'red';
  }
  if (severity === 'warning') {
    return 'orange';
  }
  if (report && report.counts.abnormal === 0 && report.counts.healthy > 0) {
    return 'green';
  }
  return 'blue';
}

function getThemeEmoji(theme: SemanticTheme, alertType?: string): string {
  if (alertType === 'test') return '🔔';
  switch (theme) {
    case 'red':
      return '🚨';
    case 'orange':
      return '⚠️';
    case 'green':
      return '✅';
    case 'blue':
    default:
      return 'ℹ️';
  }
}

function formatPlanDisplayLabel(report: NotificationRichReport): string {
  if (report.planName && report.planName.trim().length > 0) {
    return report.planName.trim();
  }
  switch (report.kind) {
    case 'test':
      return '通道连通性测试';
    case 'system_alert':
      return '系统运行监控';
    case 'morning_digest':
      return '静默时段汇总';
    default:
      return '手动诊断';
  }
}

function formatOverviewPlainText(report: NotificationRichReport): string {
  if (report.kind === 'test') {
    return '通道连通性验证（无节点检测）';
  }
  if (report.kind === 'system_alert') {
    return report.severity === 'critical' ? '严重系统告警' : '系统运行预警';
  }
  const c = report.counts;
  const base = `共 ${c.total} · 正常 ${c.healthy} · 异常 ${c.abnormal}`;
  const extras: string[] = [];
  if (c.gfwBlocked > 0) extras.push(`被墙 ${c.gfwBlocked}`);
  if (c.unreachable > 0) extras.push(`不可达 ${c.unreachable}`);
  if (c.degraded > 0) extras.push(`部分异常 ${c.degraded}`);
  if (c.recovered > 0) extras.push(`恢复 ${c.recovered}`);
  return extras.length > 0 ? `${base}（${extras.join(' · ')}）` : base;
}

function formatQuotaText(report: NotificationRichReport): string {
  return report.quotaUsage?.summaryText?.trim() || '0 额度';
}

function formatAbnormalBadge(item: NotificationAbnormalAnalysisItem): string {
  if (item.gfwBlockScopeLabel && item.gfwBlockScopeLabel.trim().length > 0) {
    if (item.statusLabel.includes(item.gfwBlockScopeLabel)) {
      return item.statusLabel;
    }
    return `${item.statusLabel}（${item.gfwBlockScopeLabel}）`;
  }
  return item.statusLabel;
}

function formatFooterParts(report: NotificationRichReport): string {
  const parts: string[] = [`NodeCheck ${report.appVersion || APP_VERSION}`];
  parts.push(report.triggerLabel?.trim() || '自动化巡检通知');
  if (report.batchId && report.batchId.trim().length > 0) {
    parts.push(`批次 ${report.batchId.trim()}`);
  }
  return parts.join(' · ');
}

function formatLatencyText(
  cnLatencySummary: string | null,
  avgRttMs: number | null,
): string | null {
  if (cnLatencySummary && cnLatencySummary.trim().length > 0) {
    return cnLatencySummary.trim();
  }
  if (avgRttMs !== null && Number.isFinite(avgRttMs)) {
    return `平均 ${Math.round(avgRttMs)}ms`;
  }
  return null;
}

// ---------------------------------------------------------------------------
// 1. Feishu Interactive Card Renderer
// ---------------------------------------------------------------------------

function buildFeishuCardPayload(
  template: SemanticTheme,
  headerTitle: string,
  elements: Array<Record<string, unknown>>,
): Record<string, unknown> {
  return {
    msg_type: 'interactive',
    card: {
      config: {
        wide_screen_mode: true,
        enable_forward: true,
      },
      header: {
        template,
        title: {
          tag: 'plain_text',
          content: truncateText(collapseInlineWhitespace(headerTitle) || 'NodeCheck 通知', 120),
        },
      },
      elements,
    },
  };
}

export function renderFeishuInteractiveCard(
  message: NotificationMessage,
  nowMs: number,
): Record<string, unknown> {
  const theme = resolveSemanticTheme(message);
  const report = message.richReport;

  if (!report) {
    const sentAtText = formatRichTestTimestamp(nowMs, DEFAULT_TIMEZONE);
    const bodyText = escapeLarkMdBlock(truncateText(message.content.trim() || '（无详细内容）', 6000));
    const elements: Array<Record<string, unknown>> = [
      {
        tag: 'div',
        fields: [
          {
            is_short: true,
            text: {
              tag: 'lark_md',
              content: `**发送时间**\n${sentAtText}`,
            },
          },
          {
            is_short: true,
            text: {
              tag: 'lark_md',
              content: `**消息类型**\n${message.alertType === 'recovery' ? '节点恢复通知' : message.alertType === 'system_alert' ? '系统监控告警' : message.alertType === 'test' ? '通道连通性测试' : '节点巡检通知'}`,
            },
          },
        ],
      },
      { tag: 'hr' },
      {
        tag: 'div',
        text: {
          tag: 'lark_md',
          content: bodyText,
        },
      },
      {
        tag: 'note',
        elements: [
          {
            tag: 'plain_text',
            content: `NodeCheck ${APP_VERSION} · 自动化巡检通知`,
          },
        ],
      },
    ];
    return buildFeishuCardPayload(theme, message.title || 'NodeCheck 通知', elements);
  }

  const durationLabel = formatDurationLabel(report.durationSec);
  const planDisplay = `${escapeLarkMdInline(formatPlanDisplayLabel(report))}${durationLabel ? ` · 耗时 ${durationLabel}` : ''}`;
  const overviewDisplay = escapeLarkMdInline(formatOverviewPlainText(report));
  const quotaDisplay = escapeLarkMdInline(formatQuotaText(report));

  const buildElements = (maxNodeRows: number, maxAbnormalRows: number, maxExplChars: number) => {
    const elements: Array<Record<string, unknown>> = [
      {
        tag: 'div',
        fields: [
          {
            is_short: true,
            text: {
              tag: 'lark_md',
              content: `**测试时间**\n${escapeLarkMdInline(report.testedAtFormatted)}`,
            },
          },
          {
            is_short: true,
            text: {
              tag: 'lark_md',
              content: `**检测计划**\n${planDisplay}`,
            },
          },
          {
            is_short: true,
            text: {
              tag: 'lark_md',
              content: `**检测结果概览**\n${overviewDisplay}`,
            },
          },
          {
            is_short: true,
            text: {
              tag: 'lark_md',
              content: `**本次消耗额度**\n${quotaDisplay}`,
            },
          },
        ],
      },
      { tag: 'hr' },
    ];

    if (report.nodeResults.length > 0) {
      const visibleNodes = report.nodeResults.slice(0, maxNodeRows);
      const nodeLines = ['**节点检测结果**'];
      for (const item of visibleNodes) {
        const emoji = getNodeStatusEmoji(item.status);
        const proto = item.ipProtocolLabel ? ` [${escapeLarkMdInline(item.ipProtocolLabel)}]` : '';
        const statusText = item.statusTransition ?? item.statusLabel;
        const latency = formatLatencyText(item.cnLatencySummary, item.avgRttMs);
        const latencySuffix = latency ? ` · ${escapeLarkMdInline(latency)}` : '';
        nodeLines.push(
          `${emoji} **${escapeLarkMdInline(item.nodeDisplayName)}**${proto} — ${escapeLarkMdInline(statusText)}${latencySuffix}`,
        );
      }
      if (report.nodeResults.length > visibleNodes.length) {
        const remaining = report.nodeResults.length - visibleNodes.length;
        nodeLines.push(`… 其余 ${remaining} 个节点请在控制台查看`);
      }
      elements.push({
        tag: 'div',
        text: {
          tag: 'lark_md',
          content: nodeLines.join('\n'),
        },
      });
    } else {
      const heading =
        report.kind === 'system_alert'
          ? '**系统告警详情**'
          : report.kind === 'test'
            ? '**通道测试说明**'
            : '**通知详情**';
      const summaryBody = escapeLarkMdBlock(
        truncateText((report.plainSummary ?? message.content).trim() || '（无详细内容）', 3000),
      );
      elements.push({
        tag: 'div',
        text: {
          tag: 'lark_md',
          content: `${heading}\n${summaryBody}`,
        },
      });
    }

    if (report.abnormalAnalysis.length > 0) {
      elements.push({ tag: 'hr' });
      const visibleAbnormal = report.abnormalAnalysis.slice(0, maxAbnormalRows);
      const analysisBlocks: string[] = ['**异常节点分析与建议**'];
      for (const item of visibleAbnormal) {
        const emoji = getNodeStatusEmoji(item.status);
        const proto = item.ipProtocolLabel ? ` [${escapeLarkMdInline(item.ipProtocolLabel)}]` : '';
        const badge = formatAbnormalBadge(item);
        const lines: string[] = [
          `${emoji} **${escapeLarkMdInline(item.nodeDisplayName)}**${proto} · ${escapeLarkMdInline(badge)}`,
        ];
        if (item.cnLatencySummary && item.cnLatencySummary.trim().length > 0) {
          lines.push(`三网延迟：${escapeLarkMdInline(item.cnLatencySummary)}`);
        }
        if (item.explanationText && item.explanationText.trim().length > 0) {
          lines.push(
            `分析：${escapeLarkMdBlock(truncateText(item.explanationText.trim(), maxExplChars))}`,
          );
        }
        if (item.remediationHint && item.remediationHint.trim().length > 0) {
          lines.push(`💡 **建议：**${escapeLarkMdInline(item.remediationHint)}`);
        }
        analysisBlocks.push(lines.join('\n'));
      }
      if (report.abnormalAnalysis.length > visibleAbnormal.length) {
        const remaining = report.abnormalAnalysis.length - visibleAbnormal.length;
        analysisBlocks.push(`… 其余 ${remaining} 个异常节点请在控制台查看`);
      }
      elements.push({
        tag: 'div',
        text: {
          tag: 'lark_md',
          content: analysisBlocks.join('\n\n'),
        },
      });
    }

    elements.push({
      tag: 'note',
      elements: [
        {
          tag: 'plain_text',
          content: formatFooterParts(report),
        },
      ],
    });

    return elements;
  };

  let payload = buildFeishuCardPayload(
    theme,
    report.headerTitle || message.title,
    buildElements(FEISHU_MAX_NODE_ROWS, FEISHU_MAX_ABNORMAL_ROWS, FEISHU_MAX_EXPLANATION_CHARS),
  );

  // Defensive JSON byte-size guard to stay comfortably within Feishu's 30 KB card limit
  if (utf8ByteLength(JSON.stringify(payload)) > FEISHU_CARD_MAX_BYTES) {
    payload = buildFeishuCardPayload(
      theme,
      report.headerTitle || message.title,
      buildElements(15, 6, 220),
    );
  }
  if (utf8ByteLength(JSON.stringify(payload)) > FEISHU_CARD_MAX_BYTES) {
    payload = buildFeishuCardPayload(
      theme,
      report.headerTitle || message.title,
      buildElements(8, 3, 120),
    );
  }

  return payload;
}

// ---------------------------------------------------------------------------
// 2. Telegram HTML Renderer with Balanced-Tag <= 4096-Char Chunk Splitting
// ---------------------------------------------------------------------------

type TelegramHtmlUnit =
  | { kind: 'line'; html: string }
  | { kind: 'raw_lines'; text: string }
  | { kind: 'blockquote'; entries: Array<{ prefixHtml?: string; rawText: string }> };

function splitEscapedPlainTextByChars(rawText: string, maxEscapedChars: number): string[] {
  const limit = Math.max(16, maxEscapedChars);
  const fullEscaped = escapeHtml(rawText);
  if (fullEscaped.length <= limit) {
    return [fullEscaped];
  }
  const pieces: string[] = [];
  let piece = '';
  for (const cp of rawText) {
    const escapedCp = escapeHtml(cp);
    if (piece.length > 0 && piece.length + escapedCp.length > limit) {
      pieces.push(piece);
      piece = escapedCp;
    } else {
      piece += escapedCp;
    }
  }
  if (piece.length > 0) {
    pieces.push(piece);
  }
  return pieces.length > 0 ? pieces : [''];
}

function packTelegramHtmlUnits(
  units: readonly TelegramHtmlUnit[],
  maxChars = TELEGRAM_HTML_MAX_CHARS,
): string[] {
  const BQ_OPEN = '<blockquote>';
  const BQ_CLOSE = '</blockquote>';
  const BQ_OVERHEAD = BQ_OPEN.length + BQ_CLOSE.length;
  const maxBqInner = Math.max(64, maxChars - BQ_OVERHEAD);

  const chunks: string[] = [];
  let current = '';

  const flushCurrent = () => {
    if (current.length > 0) {
      chunks.push(current);
      current = '';
    }
  };

  const appendSelfContainedHtml = (html: string) => {
    if (current.length === 0) {
      current = html;
      return;
    }
    if (current.length + 1 + html.length <= maxChars) {
      current += `\n${html}`;
    } else {
      flushCurrent();
      current = html;
    }
  };

  for (const unit of units) {
    if (unit.kind === 'line') {
      if (unit.html.length === 0) {
        // Avoid leading blank line on a fresh chunk
        if (current.length > 0 && current.length + 1 <= maxChars) {
          current += '\n';
        }
        continue;
      }
      if (unit.html.length <= maxChars) {
        appendSelfContainedHtml(unit.html);
      } else {
        // Safety fallback: never emit a chunk > maxChars
        appendSelfContainedHtml(truncateText(unit.html, maxChars));
      }
      continue;
    }

    if (unit.kind === 'raw_lines') {
      const rawLines = unit.text.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
      for (const rawLine of rawLines) {
        for (const piece of splitEscapedPlainTextByChars(rawLine, maxChars)) {
          appendSelfContainedHtml(piece);
        }
      }
      continue;
    }

    // unit.kind === 'blockquote': pack lines inside balanced <blockquote>...</blockquote> per chunk
    let bqBuf = '';

    const flushBqIntoCurrent = (mustStartNewChunkAfter: boolean) => {
      if (bqBuf.length === 0) {
        return;
      }
      const wrapped = `${BQ_OPEN}${bqBuf}${BQ_CLOSE}`;
      appendSelfContainedHtml(wrapped);
      bqBuf = '';
      if (mustStartNewChunkAfter) {
        flushCurrent();
      }
    };

    const availableForBq = (): number => {
      const baseUsed = current.length > 0 ? current.length + 1 : 0;
      return maxChars - baseUsed - BQ_OVERHEAD;
    };

    const pushBqLine = (renderedLine: string) => {
      const avail = availableForBq();
      if (bqBuf.length === 0) {
        if (renderedLine.length > avail && current.length > 0) {
          flushCurrent();
        }
        bqBuf = renderedLine;
        return;
      }
      if (bqBuf.length + 1 + renderedLine.length <= avail) {
        bqBuf += `\n${renderedLine}`;
      } else {
        flushBqIntoCurrent(true);
        bqBuf = renderedLine;
      }
    };

    for (const entry of unit.entries) {
      const prefix = entry.prefixHtml ?? '';
      const rawLines = entry.rawText.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
      for (let idx = 0; idx < rawLines.length; idx += 1) {
        const linePrefix = idx === 0 ? prefix : '';
        const rawLine = rawLines[idx] ?? '';
        const escapedFull = linePrefix + escapeHtml(rawLine);
        if (escapedFull.length <= maxBqInner) {
          pushBqLine(escapedFull);
        } else {
          // Oversized single line: split on codepoint/entity boundaries while keeping prefix on first piece
          const firstBudget = Math.max(32, maxBqInner - linePrefix.length);
          const firstSplit = splitEscapedPlainTextByChars(rawLine, firstBudget);
          for (let pIdx = 0; pIdx < firstSplit.length; pIdx += 1) {
            const piece = firstSplit[pIdx]!;
            const combined = pIdx === 0 ? `${linePrefix}${piece}` : piece;
            if (combined.length <= maxBqInner) {
              pushBqLine(combined);
            } else {
              // Defensive fallback if linePrefix itself was huge
              pushBqLine(truncateText(combined, maxBqInner));
            }
          }
        }
      }
    }

    flushBqIntoCurrent(false);
  }

  flushCurrent();
  return chunks.length > 0 ? chunks : [''];
}

export function renderTelegramHtmlMessages(
  message: NotificationMessage,
  nowMs: number,
): string[] {
  const theme = resolveSemanticTheme(message);
  const report = message.richReport;

  if (!report) {
    const emoji = getThemeEmoji(theme, message.alertType);
    const units: TelegramHtmlUnit[] = [
      { kind: 'line', html: `${emoji} <b>${escapeHtml(truncateText(collapseInlineWhitespace(message.title || 'NodeCheck 通知'), 240))}</b>` },
      { kind: 'line', html: `🕒 <b>发送时间</b>：<code>${escapeHtml(formatRichTestTimestamp(nowMs, DEFAULT_TIMEZONE))}</code>` },
      { kind: 'line', html: '' },
      { kind: 'raw_lines', text: message.content.trim() || '（无详细内容）' },
      { kind: 'line', html: '' },
      { kind: 'line', html: `<i>NodeCheck ${escapeHtml(APP_VERSION)} · 自动化巡检通知</i>` },
    ];
    return packTelegramHtmlUnits(units, TELEGRAM_HTML_MAX_CHARS);
  }

  const headerEmoji = getThemeEmoji(theme, report.alertType);
  const durationLabel = formatDurationLabel(report.durationSec);
  const planLine = `${escapeHtml(formatPlanDisplayLabel(report))}${durationLabel ? ` · 耗时 ${escapeHtml(durationLabel)}` : ''}`;

  const units: TelegramHtmlUnit[] = [
    {
      kind: 'line',
      html: `${headerEmoji} <b>${escapeHtml(truncateText(collapseInlineWhitespace(report.headerTitle || message.title), 240))}</b>`,
    },
    {
      kind: 'line',
      html: `🕒 <b>测试时间</b>：<code>${escapeHtml(report.testedAtFormatted)}</code>`,
    },
    {
      kind: 'line',
      html: `📋 <b>检测计划</b>：${planLine}`,
    },
  ];

  if (report.kind !== 'system_alert') {
    units.push({
      kind: 'line',
      html: `📊 <b>检测结果概览</b>：${escapeHtml(formatOverviewPlainText(report))}`,
    });
  }

  units.push({
    kind: 'line',
    html: `💳 <b>本次消耗额度</b>：${escapeHtml(formatQuotaText(report))}`,
  });

  if (report.nodeResults.length > 0) {
    units.push({ kind: 'line', html: '' });
    units.push({ kind: 'line', html: '<b>📡 节点检测结果</b>' });
    for (const item of report.nodeResults) {
      const emoji = getNodeStatusEmoji(item.status);
      const name = escapeHtml(truncateText(collapseInlineWhitespace(item.nodeDisplayName), 200));
      const proto = item.ipProtocolLabel ? ` <code>[${escapeHtml(item.ipProtocolLabel)}]</code>` : '';
      const statusText = escapeHtml(item.statusTransition ?? item.statusLabel);
      const latency = formatLatencyText(item.cnLatencySummary, item.avgRttMs);
      const latencyPart = latency ? ` · ${escapeHtml(latency)}` : '';
      units.push({
        kind: 'line',
        html: `${emoji} <b>${name}</b>${proto} — <code>${statusText}</code>${latencyPart}`,
      });
    }
  } else if (report.plainSummary || message.content) {
    units.push({ kind: 'line', html: '' });
    units.push({
      kind: 'blockquote',
      entries: [{ rawText: (report.plainSummary ?? message.content).trim() || '（无详细内容）' }],
    });
  }

  if (report.abnormalAnalysis.length > 0) {
    units.push({ kind: 'line', html: '' });
    units.push({ kind: 'line', html: '<b>🔍 异常节点分析与建议</b>' });
    for (const item of report.abnormalAnalysis) {
      const emoji = getNodeStatusEmoji(item.status);
      const name = escapeHtml(truncateText(collapseInlineWhitespace(item.nodeDisplayName), 200));
      const proto = item.ipProtocolLabel ? ` <code>[${escapeHtml(item.ipProtocolLabel)}]</code>` : '';
      const badge = escapeHtml(formatAbnormalBadge(item));
      units.push({
        kind: 'line',
        html: `${emoji} <b>${name}</b>${proto} · <code>${badge}</code>`,
      });
      const bqEntries: Array<{ prefixHtml?: string; rawText: string }> = [];
      if (item.cnLatencySummary && item.cnLatencySummary.trim().length > 0) {
        bqEntries.push({
          prefixHtml: '<b>三网延迟：</b>',
          rawText: item.cnLatencySummary.trim(),
        });
      }
      if (item.explanationText && item.explanationText.trim().length > 0) {
        bqEntries.push({
          prefixHtml: '<b>分析：</b>',
          rawText: item.explanationText.trim(),
        });
      }
      if (item.remediationHint && item.remediationHint.trim().length > 0) {
        bqEntries.push({
          prefixHtml: '💡 <b>建议：</b>',
          rawText: item.remediationHint.trim(),
        });
      }
      if (bqEntries.length > 0) {
        units.push({ kind: 'blockquote', entries: bqEntries });
      }
    }
  }

  units.push({ kind: 'line', html: '' });
  units.push({
    kind: 'line',
    html: `<i>${escapeHtml(formatFooterParts(report))}</i>`,
  });

  return packTelegramHtmlUnits(units, TELEGRAM_HTML_MAX_CHARS);
}

// ---------------------------------------------------------------------------
// 3. WeCom Markdown Renderer with <= 4096 UTF-8 Byte Chunk Splitting
// ---------------------------------------------------------------------------

function splitPrefixedTextByUtf8Bytes(
  prefix: string,
  rawText: string,
  maxBytes: number,
): string[] {
  const prefixBytes = utf8ByteLength(prefix);
  const availBytes = Math.max(16, maxBytes - prefixBytes);
  const escapedFull = escapeWeComText(rawText);
  if (utf8ByteLength(escapedFull) <= availBytes) {
    return [`${prefix}${escapedFull}`];
  }
  const out: string[] = [];
  let piece = '';
  let pieceBytes = 0;
  for (const cp of rawText) {
    const escapedCp = escapeWeComText(cp);
    const cpBytes = utf8ByteLength(escapedCp);
    if (piece.length > 0 && pieceBytes + cpBytes > availBytes) {
      out.push(`${prefix}${piece}`);
      piece = escapedCp;
      pieceBytes = cpBytes;
    } else {
      piece += escapedCp;
      pieceBytes += cpBytes;
    }
  }
  if (piece.length > 0) {
    out.push(`${prefix}${piece}`);
  }
  return out.length > 0 ? out : [prefix];
}

function packLinesByUtf8Bytes(lines: readonly string[], maxBytes = WECOM_MD_MAX_BYTES): string[] {
  const chunks: string[] = [];
  let current = '';
  let currentBytes = 0;

  for (const line of lines) {
    const lineBytes = utf8ByteLength(line);
    if (line.length === 0 && current.length === 0) {
      continue;
    }
    if (current.length > 0) {
      if (currentBytes + 1 + lineBytes <= maxBytes) {
        current += `\n${line}`;
        currentBytes += 1 + lineBytes;
        continue;
      }
      chunks.push(current);
      current = '';
      currentBytes = 0;
      if (line.length === 0) {
        continue;
      }
    }
    if (lineBytes <= maxBytes) {
      current = line;
      currentBytes = lineBytes;
    } else {
      // Defensive codepoint split if a styled line somehow exceeded maxBytes
      let piece = '';
      let pieceBytes = 0;
      for (const cp of line) {
        const cpBytes = utf8CodePointBytes(cp.codePointAt(0)!);
        if (piece.length > 0 && pieceBytes + cpBytes > maxBytes) {
          chunks.push(piece);
          piece = cp;
          pieceBytes = cpBytes;
        } else {
          piece += cp;
          pieceBytes += cpBytes;
        }
      }
      if (piece.length > 0) {
        current = piece;
        currentBytes = pieceBytes;
      }
    }
  }
  if (current.length > 0) {
    chunks.push(current);
  }
  return chunks.length > 0 ? chunks : [''];
}

function getWeComStatusFontColor(status: NodeStatus): 'info' | 'warning' | 'comment' {
  if (status === 'healthy') return 'info';
  if (
    status === 'gfw_blocked' ||
    status === 'endpoint_unreachable' ||
    status === 'partial_degraded'
  ) {
    return 'warning';
  }
  return 'comment';
}

export function renderWeComMarkdownMessages(
  message: NotificationMessage,
  nowMs: number,
): string[] {
  const theme = resolveSemanticTheme(message);
  const report = message.richReport;

  if (!report) {
    const emoji = getThemeEmoji(theme, message.alertType);
    const lines: string[] = [
      `### ${emoji} ${escapeWeComInline(truncateText(message.title || 'NodeCheck 通知', 180))}`,
      `> **发送时间**：${formatRichTestTimestamp(nowMs, DEFAULT_TIMEZONE)}`,
      '',
    ];
    for (const rawLine of (message.content.trim() || '（无详细内容）').split(/\r?\n/)) {
      lines.push(...splitPrefixedTextByUtf8Bytes('', rawLine, WECOM_MD_MAX_BYTES));
    }
    lines.push('', `<font color="comment">NodeCheck ${APP_VERSION} · 自动化巡检通知</font>`);
    return packLinesByUtf8Bytes(lines, WECOM_MD_MAX_BYTES);
  }

  const headerEmoji = getThemeEmoji(theme, report.alertType);
  const durationLabel = formatDurationLabel(report.durationSec);
  const planLine = `${escapeWeComInline(formatPlanDisplayLabel(report))}${durationLabel ? ` · 耗时 ${durationLabel}` : ''}`;

  const lines: string[] = [
    `### ${headerEmoji} ${escapeWeComInline(truncateText(report.headerTitle || message.title, 180))}`,
    `> **测试时间**：${escapeWeComInline(report.testedAtFormatted)}`,
    `> **检测计划**：${planLine}`,
  ];

  if (report.kind === 'test' || report.kind === 'system_alert') {
    const ovColor = report.severity === 'critical' || report.severity === 'warning' ? 'warning' : 'info';
    lines.push(
      `> **检测概览**：<font color="${ovColor}">${escapeWeComInline(formatOverviewPlainText(report))}</font>`,
    );
  } else {
    const c = report.counts;
    const abnColor = c.abnormal > 0 ? 'warning' : 'comment';
    const extras: string[] = [];
    if (c.gfwBlocked > 0) extras.push(`被墙 ${c.gfwBlocked}`);
    if (c.unreachable > 0) extras.push(`不可达 ${c.unreachable}`);
    if (c.degraded > 0) extras.push(`部分异常 ${c.degraded}`);
    if (c.recovered > 0) extras.push(`恢复 ${c.recovered}`);
    const extraSuffix = extras.length > 0 ? `（${extras.join(' · ')}）` : '';
    lines.push(
      `> **检测概览**：共 ${c.total} · <font color="info">正常 ${c.healthy}</font> · <font color="${abnColor}">异常 ${c.abnormal}</font>${extraSuffix}`,
    );
  }

  lines.push(`> **本次消耗额度**：${escapeWeComInline(formatQuotaText(report))}`);

  if (report.nodeResults.length > 0) {
    lines.push('', '**节点检测结果**');
    for (const item of report.nodeResults) {
      const emoji = getNodeStatusEmoji(item.status);
      const name = escapeWeComInline(truncateText(item.nodeDisplayName, 160));
      const proto = item.ipProtocolLabel ? ` \`[${escapeWeComInline(item.ipProtocolLabel)}]\`` : '';
      const color = getWeComStatusFontColor(item.status);
      const statusText = escapeWeComInline(item.statusTransition ?? item.statusLabel);
      const latency = formatLatencyText(item.cnLatencySummary, item.avgRttMs);
      const latencyPart = latency ? ` · ${escapeWeComInline(latency)}` : '';
      lines.push(`- ${emoji} **${name}**${proto}：<font color="${color}">${statusText}</font>${latencyPart}`);
    }
  } else if (report.plainSummary || message.content) {
    lines.push('');
    for (const rawLine of (report.plainSummary ?? message.content).trim().split(/\r?\n/)) {
      lines.push(...splitPrefixedTextByUtf8Bytes('> ', rawLine, WECOM_MD_MAX_BYTES));
    }
  }

  if (report.abnormalAnalysis.length > 0) {
    lines.push('', '**异常节点分析与建议**');
    for (const item of report.abnormalAnalysis) {
      const emoji = getNodeStatusEmoji(item.status);
      const name = escapeWeComInline(truncateText(item.nodeDisplayName, 160));
      const proto = item.ipProtocolLabel ? ` \`[${escapeWeComInline(item.ipProtocolLabel)}]\`` : '';
      const badge = escapeWeComInline(formatAbnormalBadge(item));
      lines.push(`> ${emoji} **${name}**${proto}（<font color="warning">${badge}</font>）`);
      if (item.cnLatencySummary && item.cnLatencySummary.trim().length > 0) {
        lines.push(
          ...splitPrefixedTextByUtf8Bytes('> 三网延迟：', item.cnLatencySummary.trim(), WECOM_MD_MAX_BYTES),
        );
      }
      if (item.explanationText && item.explanationText.trim().length > 0) {
        const explLines = item.explanationText.trim().split(/\r?\n/);
        for (let i = 0; i < explLines.length; i += 1) {
          const prefix = i === 0 ? '> 分析：' : '> ';
          lines.push(...splitPrefixedTextByUtf8Bytes(prefix, explLines[i] ?? '', WECOM_MD_MAX_BYTES));
        }
      }
      if (item.remediationHint && item.remediationHint.trim().length > 0) {
        lines.push(
          ...splitPrefixedTextByUtf8Bytes('> 💡 **建议**：', item.remediationHint.trim(), WECOM_MD_MAX_BYTES),
        );
      }
    }
  }

  lines.push('', `<font color="comment">${escapeWeComInline(formatFooterParts(report))}</font>`);

  return packLinesByUtf8Bytes(lines, WECOM_MD_MAX_BYTES);
}

// ---------------------------------------------------------------------------
// 4. Email Responsive HTML Report Card Renderer
// ---------------------------------------------------------------------------

interface EmailThemePalette {
  accent: string;
  badgeBg: string;
  badgeText: string;
  badgeLabel: string;
}

function getEmailThemePalette(
  theme: SemanticTheme,
  alertType?: string,
): EmailThemePalette {
  if (alertType === 'test') {
    return { accent: '#1D4ED8', badgeBg: '#EFF6FF', badgeText: '#1D4ED8', badgeLabel: '连通性测试' };
  }
  switch (theme) {
    case 'red':
      return { accent: '#DC2626', badgeBg: '#FEF2F2', badgeText: '#991B1B', badgeLabel: '严重告警' };
    case 'orange':
      return { accent: '#D97706', badgeBg: '#FFFBEB', badgeText: '#92400E', badgeLabel: '异常预警' };
    case 'green':
      return {
        accent: '#059669',
        badgeBg: '#ECFDF5',
        badgeText: '#065F46',
        badgeLabel: alertType === 'recovery' ? '节点恢复' : '全部正常',
      };
    case 'blue':
    default:
      return { accent: '#1D4ED8', badgeBg: '#EFF6FF', badgeText: '#1D4ED8', badgeLabel: '巡检通知' };
  }
}

function getEmailStatusPillStyle(status: NodeStatus): { bg: string; color: string; border: string } {
  switch (status) {
    case 'healthy':
      return { bg: '#ECFDF5', color: '#065F46', border: '#A7F3D0' };
    case 'gfw_blocked':
    case 'endpoint_unreachable':
      return { bg: '#FEF2F2', color: '#991B1B', border: '#FECACA' };
    case 'partial_degraded':
      return { bg: '#FFFBEB', color: '#92400E', border: '#FDE68A' };
    case 'check_error_indeterminate':
    case 'unsupported_protocol':
    default:
      return { bg: '#F1F5F9', color: '#475569', border: '#CBD5E1' };
  }
}

function formatMultilineHtml(text: string): string {
  return escapeHtml(text.replace(/\r\n/g, '\n').replace(/\r/g, '\n')).replace(/\n/g, '<br/>');
}

export function renderEmailHtmlReport(message: NotificationMessage, nowMs: number): string {
  const theme = resolveSemanticTheme(message);
  const report = message.richReport;
  const palette = getEmailThemePalette(theme, report?.alertType ?? message.alertType);

  if (!report) {
    const sentAt = formatRichTestTimestamp(nowMs, DEFAULT_TIMEZONE);
    return `<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/></head>
<body style="margin:0;padding:24px 12px;background-color:#F8FAFC;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'PingFang SC','Microsoft YaHei',sans-serif;color:#0F172A;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:640px;margin:0 auto;background-color:#FFFFFF;border:1px solid #E2E8F0;border-radius:12px;overflow:hidden;">
    <tr><td style="height:5px;background-color:${palette.accent};font-size:0;line-height:0;">&nbsp;</td></tr>
    <tr>
      <td style="padding:24px 24px 16px;">
        <div style="margin-bottom:8px;">
          <span style="display:inline-block;padding:3px 10px;border-radius:999px;background-color:${palette.badgeBg};color:${palette.badgeText};font-size:12px;font-weight:600;">${escapeHtml(palette.badgeLabel)}</span>
        </div>
        <h1 style="margin:0 0 8px;font-size:18px;line-height:1.4;color:#0F172A;">${escapeHtml(message.title || 'NodeCheck 通知')}</h1>
        <p style="margin:0;font-size:12px;color:#64748B;">发送时间：${escapeHtml(sentAt)}</p>
      </td>
    </tr>
    <tr>
      <td style="padding:0 24px 24px;">
        <div style="padding:16px;background-color:#F8FAFC;border:1px solid #E2E8F0;border-radius:8px;font-size:13px;line-height:1.65;color:#1E293B;">
          ${formatMultilineHtml(message.content.trim() || '（无详细内容）')}
        </div>
      </td>
    </tr>
    <tr>
      <td style="padding:14px 24px;background-color:#F8FAFC;border-top:1px solid #E2E8F0;font-size:12px;color:#64748B;">
        NodeCheck ${escapeHtml(APP_VERSION)} · 自动化巡检通知
      </td>
    </tr>
  </table>
</body>
</html>`;
  }

  const durationLabel = formatDurationLabel(report.durationSec);
  const planName = formatPlanDisplayLabel(report);
  const quotaText = formatQuotaText(report);
  const totalCostUnits = report.quotaUsage ? report.quotaUsage.totalCostUnits : 0;

  const metaPieces = [
    `测试时间：<strong>${escapeHtml(report.testedAtFormatted)}</strong>`,
    `检测计划：<strong>${escapeHtml(planName)}</strong>`,
  ];
  if (durationLabel) {
    metaPieces.push(`耗时：<strong>${escapeHtml(durationLabel)}</strong>`);
  }
  if (report.triggerLabel) {
    metaPieces.push(`触发：<strong>${escapeHtml(report.triggerLabel)}</strong>`);
  }

  const kpiSection = `
    <tr>
      <td style="padding:0 24px 16px;">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="border-collapse:separate;border-spacing:8px 0;margin:0 -8px;">
          <tr>
            <td width="25%" style="padding:12px 10px;background-color:#F8FAFC;border:1px solid #E2E8F0;border-radius:8px;text-align:center;">
              <div style="font-size:11px;color:#64748B;margin-bottom:4px;">总节点</div>
              <div style="font-size:20px;font-weight:700;color:#0F172A;">${report.counts.total}</div>
            </td>
            <td width="25%" style="padding:12px 10px;background-color:#ECFDF5;border:1px solid #A7F3D0;border-radius:8px;text-align:center;">
              <div style="font-size:11px;color:#065F46;margin-bottom:4px;">正常</div>
              <div style="font-size:20px;font-weight:700;color:#059669;">${report.counts.healthy}</div>
            </td>
            <td width="25%" style="padding:12px 10px;background-color:${report.counts.abnormal > 0 ? '#FEF2F2' : '#F8FAFC'};border:1px solid ${report.counts.abnormal > 0 ? '#FECACA' : '#E2E8F0'};border-radius:8px;text-align:center;">
              <div style="font-size:11px;color:${report.counts.abnormal > 0 ? '#991B1B' : '#64748B'};margin-bottom:4px;">异常</div>
              <div style="font-size:20px;font-weight:700;color:${report.counts.abnormal > 0 ? '#DC2626' : '#0F172A'};">${report.counts.abnormal}</div>
            </td>
            <td width="25%" style="padding:12px 10px;background-color:#EFF6FF;border:1px solid #BFDBFE;border-radius:8px;text-align:center;">
              <div style="font-size:11px;color:#1E40AF;margin-bottom:4px;">消耗额度</div>
              <div style="font-size:20px;font-weight:700;color:#1D4ED8;">${totalCostUnits}</div>
            </td>
          </tr>
        </table>
        <div style="margin-top:10px;padding:10px 12px;background-color:#F8FAFC;border:1px solid #E2E8F0;border-radius:8px;font-size:12px;color:#334155;">
          <strong>本次消耗额度：</strong>${escapeHtml(quotaText)}
        </div>
      </td>
    </tr>`;

  let nodeResultsSection = '';
  if (report.nodeResults.length > 0) {
    const rowsHtml = report.nodeResults
      .map((item) => {
        const pill = getEmailStatusPillStyle(item.status);
        const statusText = item.statusTransition ?? item.statusLabel;
        const latency = formatLatencyText(item.cnLatencySummary, item.avgRttMs) ?? '—';
        const proto = item.ipProtocolLabel ?? '—';
        return `<tr>
          <td style="padding:10px 10px;border-bottom:1px solid #E2E8F0;font-size:13px;color:#0F172A;font-weight:600;word-break:break-word;">${escapeHtml(item.nodeDisplayName)}</td>
          <td style="padding:10px 8px;border-bottom:1px solid #E2E8F0;font-size:12px;color:#475569;white-space:nowrap;">${escapeHtml(proto)}</td>
          <td style="padding:10px 8px;border-bottom:1px solid #E2E8F0;white-space:nowrap;">
            <span style="display:inline-block;padding:2px 8px;border-radius:999px;background-color:${pill.bg};color:${pill.color};border:1px solid ${pill.border};font-size:12px;font-weight:600;">${escapeHtml(statusText)}</span>
          </td>
          <td style="padding:10px 10px;border-bottom:1px solid #E2E8F0;font-size:12px;color:#475569;">${escapeHtml(latency)}</td>
        </tr>`;
      })
      .join('\n');

    nodeResultsSection = `
    <tr>
      <td style="padding:0 24px 20px;">
        <h2 style="margin:0 0 10px;font-size:14px;font-weight:700;color:#0F172A;">节点检测结果</h2>
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="border-collapse:collapse;border:1px solid #E2E8F0;border-radius:8px;overflow:hidden;">
          <thead>
            <tr style="background-color:#F8FAFC;">
              <th align="left" style="padding:9px 10px;border-bottom:1px solid #E2E8F0;font-size:12px;color:#475569;font-weight:600;">节点</th>
              <th align="left" style="padding:9px 8px;border-bottom:1px solid #E2E8F0;font-size:12px;color:#475569;font-weight:600;">协议</th>
              <th align="left" style="padding:9px 8px;border-bottom:1px solid #E2E8F0;font-size:12px;color:#475569;font-weight:600;">检测状态</th>
              <th align="left" style="padding:9px 10px;border-bottom:1px solid #E2E8F0;font-size:12px;color:#475569;font-weight:600;">延迟 / 摘要</th>
            </tr>
          </thead>
          <tbody>
            ${rowsHtml}
          </tbody>
        </table>
      </td>
    </tr>`;
  } else if (report.plainSummary || message.content) {
    const titleLabel =
      report.kind === 'system_alert'
        ? '系统告警详情'
        : report.kind === 'test'
          ? '通道测试说明'
          : '通知详情';
    nodeResultsSection = `
    <tr>
      <td style="padding:0 24px 20px;">
        <h2 style="margin:0 0 10px;font-size:14px;font-weight:700;color:#0F172A;">${titleLabel}</h2>
        <div style="padding:14px 16px;background-color:#F8FAFC;border:1px solid #E2E8F0;border-left:4px solid ${palette.accent};border-radius:8px;font-size:13px;line-height:1.65;color:#1E293B;">
          ${formatMultilineHtml((report.plainSummary ?? message.content).trim() || '（无详细内容）')}
        </div>
      </td>
    </tr>`;
  }

  let abnormalSection = '';
  if (report.abnormalAnalysis.length > 0) {
    const callouts = report.abnormalAnalysis
      .map((item) => {
        const isCriticalNode =
          item.status === 'gfw_blocked' || item.status === 'endpoint_unreachable';
        const bg = isCriticalNode ? '#FEF2F2' : '#FFFBEB';
        const borderLeft = isCriticalNode ? '#DC2626' : '#D97706';
        const borderOuter = isCriticalNode ? '#FECACA' : '#FDE68A';
        const titleColor = isCriticalNode ? '#991B1B' : '#92400E';
        const badge = formatAbnormalBadge(item);
        const protoTag = item.ipProtocolLabel
          ? ` <span style="display:inline-block;padding:1px 6px;border-radius:4px;background-color:#FFFFFF;border:1px solid ${borderOuter};font-size:11px;color:#475569;">${escapeHtml(item.ipProtocolLabel)}</span>`
          : '';
        const latencyBlock =
          item.cnLatencySummary && item.cnLatencySummary.trim().length > 0
            ? `<div style="margin-top:6px;font-size:12px;color:#475569;"><strong>三网延迟：</strong>${escapeHtml(item.cnLatencySummary.trim())}</div>`
            : '';
        const explBlock =
          item.explanationText && item.explanationText.trim().length > 0
            ? `<div style="margin-top:6px;font-size:13px;line-height:1.6;color:#1E293B;"><strong>原因分析：</strong>${formatMultilineHtml(item.explanationText.trim())}</div>`
            : '';
        const hintBlock =
          item.remediationHint && item.remediationHint.trim().length > 0
            ? `<div style="margin-top:8px;padding:8px 10px;background-color:#FFFFFF;border:1px solid ${borderOuter};border-radius:6px;font-size:12px;color:${titleColor};"><strong>💡 处置建议：</strong>${escapeHtml(item.remediationHint.trim())}</div>`
            : '';

        return `<div style="margin-bottom:12px;padding:12px 14px;background-color:${bg};border:1px solid ${borderOuter};border-left:4px solid ${borderLeft};border-radius:8px;">
          <div style="font-size:13px;font-weight:700;color:${titleColor};">${escapeHtml(item.nodeDisplayName)}${protoTag} · ${escapeHtml(badge)}</div>
          ${latencyBlock}
          ${explBlock}
          ${hintBlock}
        </div>`;
      })
      .join('\n');

    abnormalSection = `
    <tr>
      <td style="padding:0 24px 16px;">
        <h2 style="margin:0 0 10px;font-size:14px;font-weight:700;color:#0F172A;">异常节点分析与建议</h2>
        ${callouts}
      </td>
    </tr>`;
  }

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/></head>
<body style="margin:0;padding:24px 12px;background-color:#F8FAFC;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'PingFang SC','Microsoft YaHei',sans-serif;color:#0F172A;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:640px;margin:0 auto;background-color:#FFFFFF;border:1px solid #E2E8F0;border-radius:12px;overflow:hidden;">
    <tr><td style="height:5px;background-color:${palette.accent};font-size:0;line-height:0;">&nbsp;</td></tr>
    <tr>
      <td style="padding:24px 24px 16px;">
        <div style="margin-bottom:8px;">
          <span style="display:inline-block;padding:3px 10px;border-radius:999px;background-color:${palette.badgeBg};color:${palette.badgeText};font-size:12px;font-weight:600;">${escapeHtml(palette.badgeLabel)}</span>
        </div>
        <h1 style="margin:0 0 10px;font-size:18px;line-height:1.4;color:#0F172A;">${escapeHtml(report.headerTitle || message.title)}</h1>
        <div style="font-size:12px;line-height:1.7;color:#475569;">${metaPieces.join(' &nbsp;·&nbsp; ')}</div>
      </td>
    </tr>
    ${kpiSection}
    ${nodeResultsSection}
    ${abnormalSection}
    <tr>
      <td style="padding:14px 24px;background-color:#F8FAFC;border-top:1px solid #E2E8F0;font-size:12px;color:#64748B;">
        ${escapeHtml(formatFooterParts(report))}
      </td>
    </tr>
  </table>
</body>
</html>`;
}

// ---------------------------------------------------------------------------
// 5. Standard Markdown Report Renderer (PushPlus markdown & Apprise markdown)
// ---------------------------------------------------------------------------

export function renderRichMarkdownReport(message: NotificationMessage, nowMs: number): string {
  const theme = resolveSemanticTheme(message);
  const report = message.richReport;

  if (!report) {
    const emoji = getThemeEmoji(theme, message.alertType);
    return [
      `## ${emoji} ${escapeStandardMdInline(message.title || 'NodeCheck 通知')}`,
      '',
      `- **发送时间**：${formatRichTestTimestamp(nowMs, DEFAULT_TIMEZONE)}`,
      '',
      escapeStandardMdBlock(message.content.trim() || '（无详细内容）'),
      '',
      '---',
      `*NodeCheck ${APP_VERSION} · 自动化巡检通知*`,
    ].join('\n');
  }

  const headerEmoji = getThemeEmoji(theme, report.alertType);
  const durationLabel = formatDurationLabel(report.durationSec);
  const planDisplay = `${escapeStandardMdInline(formatPlanDisplayLabel(report))}${durationLabel ? ` · 耗时 ${durationLabel}` : ''}`;

  const sections: string[] = [
    `## ${headerEmoji} ${escapeStandardMdInline(report.headerTitle || message.title)}`,
    '',
    `- **测试时间**：${escapeStandardMdInline(report.testedAtFormatted)}`,
    `- **检测计划**：${planDisplay}`,
    `- **检测结果概览**：${escapeStandardMdInline(formatOverviewPlainText(report))}`,
    `- **本次消耗额度**：${escapeStandardMdInline(formatQuotaText(report))}`,
  ];

  if (report.nodeResults.length > 0) {
    sections.push('', '### 节点检测结果', '');
    sections.push('| 节点 | 协议 | 状态 | 延迟 / 摘要 |');
    sections.push('| --- | --- | --- | --- |');
    for (const item of report.nodeResults) {
      const emoji = getNodeStatusEmoji(item.status);
      const name = escapeStandardMdInline(item.nodeDisplayName);
      const proto = item.ipProtocolLabel ? escapeStandardMdInline(item.ipProtocolLabel) : '-';
      const statusText = escapeStandardMdInline(item.statusTransition ?? item.statusLabel);
      const latency = formatLatencyText(item.cnLatencySummary, item.avgRttMs);
      sections.push(
        `| ${emoji} ${name} | ${proto} | ${statusText} | ${latency ? escapeStandardMdInline(latency) : '-'} |`,
      );
    }
  } else if (report.plainSummary || message.content) {
    sections.push('', '### 通知详情', '', escapeStandardMdBlock((report.plainSummary ?? message.content).trim()));
  }

  if (report.abnormalAnalysis.length > 0) {
    sections.push('', '### 异常节点分析与建议', '');
    for (const item of report.abnormalAnalysis) {
      const emoji = getNodeStatusEmoji(item.status);
      const proto = item.ipProtocolLabel ? ` [${escapeStandardMdInline(item.ipProtocolLabel)}]` : '';
      const badge = escapeStandardMdInline(formatAbnormalBadge(item));
      sections.push(`#### ${emoji} ${escapeStandardMdInline(item.nodeDisplayName)}${proto} · ${badge}`);
      if (item.cnLatencySummary && item.cnLatencySummary.trim().length > 0) {
        sections.push(`- **三网延迟**：${escapeStandardMdInline(item.cnLatencySummary.trim())}`);
      }
      if (item.explanationText && item.explanationText.trim().length > 0) {
        sections.push(`- **原因分析**：${escapeStandardMdBlock(item.explanationText.trim())}`);
      }
      if (item.remediationHint && item.remediationHint.trim().length > 0) {
        sections.push(`> 💡 **建议**：${escapeStandardMdInline(item.remediationHint.trim())}`);
      }
      sections.push('');
    }
  }

  sections.push('---', `*${escapeStandardMdInline(formatFooterParts(report))}*`);
  return sections.join('\n');
}
