import { env } from 'cloudflare:workers';
import { eq } from 'drizzle-orm';
import { beforeEach, describe, expect, it } from 'vitest';
import { createDb } from '../src/db/client';
import {
  checkBatches,
  checkPlans,
  checkTasks,
  nodeBatchSummaries,
  nodes,
  notificationChannels,
  notificationLogs,
  notificationPolicies,
  providerAccounts,
} from '../src/db/schema';
import {
  computeFeishuSign,
  estimateChannelMessageSubrequests,
  registerChannelSender,
  renderRestrictedTemplate,
  sendNotificationToChannel,
  splitMessageByLimit,
  type NotificationChannelDescriptor,
  type NotificationMessage,
} from '../src/notifications/channels';
import { APP_VERSION } from '@nodecheck/shared';
import {
  buildMorningDigest,
  buildSystemAlertDispatch,
  evaluateNotificationPolicy,
  evaluateNotificationPolicyDetailed,
  isInQuietHours,
  maskGfwBlockScopeForStatus,
  maskRemediationHintForStatus,
  type BatchNodeResultInput,
  type NotificationBatchMetadata,
  type NotificationPolicyInput,
  type RecentNotificationLogInput,
} from '../src/notifications/policy';
import {
  formatDurationLabel,
  formatQuotaUsageSummary,
  formatRichTestTimestamp,
  renderEmailHtmlReport,
  renderFeishuInteractiveCard,
  renderRichMarkdownReport,
  renderTelegramHtmlMessages,
  renderWeComMarkdownMessages,
  type NotificationRichReport,
} from '../src/notifications/rich-format';
import { handleCheckQueueBatch } from '../src/queue/consumer';
import {
  estimateQueueMessageSubrequests,
  handleNotifyMessage,
  type QueueNotifyPayload,
  type QueuePayload,
} from '../src/queue/handlers';
import { encryptSecret } from '../src/security/crypto';
import { applyInitialMigration } from './helpers/migrate';

const utf8Encoder = new TextEncoder();

async function resetDb(): Promise<void> {
  await applyInitialMigration(env.DB);
  const tables = [
    'notification_logs',
    'outbox_events',
    'notification_policies',
    'notification_channels',
    'node_batch_summaries',
    'node_current_states',
    'node_plan_states',
    'probe_observations',
    'check_tasks',
    'check_batches',
    'check_plans',
    'provider_accounts',
    'nodes',
  ];
  for (const table of tables) {
    await env.DB.prepare(`DELETE FROM ${table}`).run();
  }
}

describe('notifications policy engine (3D matrix, cooldown, quiet hours, system alerts)', () => {
  it('stays silent when contentMode=abnormal_only and all nodes are healthy', () => {
    const plan = evaluateNotificationPolicy(
      {
        contentMode: 'abnormal_only',
        aggregationMode: 'batch_summary',
        triggerMode: 'incident_and_recovery',
        cooldownMin: 60,
        channelIds: ['c1'],
      },
      [{ nodeId: 'n1', status: 'healthy', prevStatus: 'healthy', statusChanged: false }],
      [],
      Date.now(),
    );
    expect(plan).toHaveLength(0);
  });

  it('sends when contentMode=all_nodes and triggerMode=every_run even if all nodes are healthy', () => {
    const now = Date.parse('2026-12-07T04:00:00Z');
    const summaryPlan = evaluateNotificationPolicy(
      {
        contentMode: 'all_nodes',
        aggregationMode: 'batch_summary',
        triggerMode: 'every_run',
        cooldownMin: 60,
        channelIds: ['c1', 'c2'],
      },
      [
        { nodeId: 'n1', nodeName: 'HK-1', status: 'healthy', prevStatus: 'healthy', statusChanged: false },
        { nodeId: 'n2', nodeName: 'JP-1', status: 'healthy', prevStatus: 'healthy', statusChanged: false },
      ],
      [],
      now,
    );
    expect(summaryPlan).toHaveLength(2);
    expect(summaryPlan[0]?.aggregationMode).toBe('batch_summary');
    expect(summaryPlan[0]?.nodeIds).toEqual(['n1', 'n2']);
    expect(summaryPlan[0]?.alertType).toBe('node_result');

    const perNodePlan = evaluateNotificationPolicy(
      {
        contentMode: 'all_nodes',
        aggregationMode: 'per_node',
        triggerMode: 'every_run',
        cooldownMin: 60,
        channelIds: ['c1'],
      },
      [
        { nodeId: 'n1', nodeName: 'HK-1', status: 'healthy', prevStatus: 'healthy', statusChanged: false },
        { nodeId: 'n2', nodeName: 'JP-1', status: 'healthy', prevStatus: 'healthy', statusChanged: false },
      ],
      [],
      now,
    );
    expect(perNodePlan).toHaveLength(2);
    expect(perNodePlan.map((p) => p.nodeId)).toEqual(['n1', 'n2']);
  });

  it('handles aggregationMode batch_summary vs per_node orthogonally for multiple abnormal nodes', () => {
    const now = Date.parse('2026-12-07T04:00:00Z');
    const batchResults: BatchNodeResultInput[] = [
      { nodeId: 'n1', nodeName: 'HK-1', status: 'endpoint_unreachable', prevStatus: 'healthy', statusChanged: true },
      { nodeId: 'n2', nodeName: 'JP-1', status: 'partial_degraded', prevStatus: 'healthy', statusChanged: true },
      { nodeId: 'n3', nodeName: 'SG-1', status: 'healthy', prevStatus: 'healthy', statusChanged: false },
    ];

    const summaryPlans = evaluateNotificationPolicy(
      {
        contentMode: 'abnormal_only',
        aggregationMode: 'batch_summary',
        triggerMode: 'incident_and_recovery',
        cooldownMin: 60,
        channelIds: ['c1'],
      },
      batchResults,
      [],
      now,
    );
    expect(summaryPlans).toHaveLength(1);
    expect(summaryPlans[0]?.nodeId).toBeNull();
    expect(summaryPlans[0]?.nodeIds).toEqual(['n1', 'n2']);
    expect(summaryPlans[0]?.content).toContain('HK-1');
    expect(summaryPlans[0]?.content).toContain('JP-1');
    expect(summaryPlans[0]?.content).not.toContain('SG-1');

    const perNodePlans = evaluateNotificationPolicy(
      {
        contentMode: 'abnormal_only',
        aggregationMode: 'per_node',
        triggerMode: 'incident_and_recovery',
        cooldownMin: 60,
        channelIds: ['c1', 'c2'],
      },
      batchResults,
      [],
      now,
    );
    // 2 abnormal nodes * 2 channels = 4 dispatches
    expect(perNodePlans).toHaveLength(4);
    expect(perNodePlans.map((p) => `${p.channelId}:${p.nodeId}`)).toEqual([
      'c1:n1',
      'c1:n2',
      'c2:n1',
      'c2:n2',
    ]);
  });

  it('differentiates every_run, state_change_only, and incident_and_recovery trigger modes', () => {
    const now = Date.parse('2026-12-07T04:00:00Z');

    // Abnormal -> abnormal de-escalation (endpoint_unreachable -> partial_degraded, statusChanged=true)
    const deescalation: BatchNodeResultInput[] = [
      {
        nodeId: 'n1',
        status: 'partial_degraded',
        prevStatus: 'endpoint_unreachable',
        statusChanged: true,
      },
    ];
    // Ongoing unchanged abnormal
    const ongoingAbnormal: BatchNodeResultInput[] = [
      {
        nodeId: 'n1',
        status: 'endpoint_unreachable',
        prevStatus: 'endpoint_unreachable',
        statusChanged: false,
      },
    ];
    // Recovery under abnormal_only
    const recovery: BatchNodeResultInput[] = [
      {
        nodeId: 'n1',
        status: 'healthy',
        prevStatus: 'endpoint_unreachable',
        statusChanged: true,
      },
    ];

    // every_run: triggers on ongoing abnormal (no recent logs)
    expect(
      evaluateNotificationPolicy(
        {
          contentMode: 'abnormal_only',
          aggregationMode: 'per_node',
          triggerMode: 'every_run',
          cooldownMin: 60,
          channelIds: ['c1'],
        },
        ongoingAbnormal,
        [],
        now,
      ),
    ).toHaveLength(1);

    // state_change_only: silent on ongoing unchanged abnormal, fires on de-escalation AND recovery
    expect(
      evaluateNotificationPolicy(
        {
          contentMode: 'abnormal_only',
          aggregationMode: 'per_node',
          triggerMode: 'state_change_only',
          cooldownMin: 60,
          channelIds: ['c1'],
        },
        ongoingAbnormal,
        [],
        now,
      ),
    ).toHaveLength(0);

    expect(
      evaluateNotificationPolicy(
        {
          contentMode: 'abnormal_only',
          aggregationMode: 'per_node',
          triggerMode: 'state_change_only',
          cooldownMin: 60,
          channelIds: ['c1'],
        },
        deescalation,
        [],
        now,
      ),
    ).toHaveLength(1);

    const stateChangeRecovery = evaluateNotificationPolicy(
      {
        contentMode: 'abnormal_only',
        aggregationMode: 'per_node',
        triggerMode: 'state_change_only',
        cooldownMin: 60,
        channelIds: ['c1'],
      },
      recovery,
      [],
      now,
    );
    expect(stateChangeRecovery).toHaveLength(1);
    expect(stateChangeRecovery[0]?.alertType).toBe('recovery');

    // incident_and_recovery: silent on de-escalation and ongoing unchanged abnormal, fires on recovery even under abnormal_only
    expect(
      evaluateNotificationPolicy(
        {
          contentMode: 'abnormal_only',
          aggregationMode: 'per_node',
          triggerMode: 'incident_and_recovery',
          cooldownMin: 60,
          repeatIntervalHr: 0,
          channelIds: ['c1'],
        },
        deescalation,
        [],
        now,
      ),
    ).toHaveLength(0);

    expect(
      evaluateNotificationPolicy(
        {
          contentMode: 'abnormal_only',
          aggregationMode: 'per_node',
          triggerMode: 'incident_and_recovery',
          cooldownMin: 60,
          repeatIntervalHr: 0,
          channelIds: ['c1'],
        },
        ongoingAbnormal,
        [],
        now,
      ),
    ).toHaveLength(0);

    const incRecovery = evaluateNotificationPolicy(
      {
        contentMode: 'abnormal_only',
        aggregationMode: 'batch_summary',
        triggerMode: 'incident_and_recovery',
        cooldownMin: 60,
        channelIds: ['c1'],
      },
      recovery,
      [],
      now,
    );
    expect(incRecovery).toHaveLength(1);
    expect(incRecovery[0]?.alertType).toBe('recovery');
  });

  it('never triggers node fault alerts for check_error_indeterminate or unsupported_protocol (Spec 7.3)', () => {
    const now = Date.parse('2026-12-07T04:00:00Z');
    const nonAlertResults: BatchNodeResultInput[] = [
      {
        nodeId: 'n_ind',
        status: 'check_error_indeterminate',
        prevStatus: 'healthy',
        statusChanged: true,
      },
      {
        nodeId: 'n_udp',
        status: 'unsupported_protocol',
        prevStatus: null,
        statusChanged: true,
      },
    ];

    const triggerModes: NotificationPolicyInput['triggerMode'][] = [
      'every_run',
      'state_change_only',
      'incident_and_recovery',
    ];
    const contentModes: NotificationPolicyInput['contentMode'][] = ['abnormal_only', 'all_nodes'];

    for (const contentMode of contentModes) {
      for (const triggerMode of triggerModes) {
        const plan = evaluateNotificationPolicy(
          {
            contentMode,
            aggregationMode: 'batch_summary',
            triggerMode,
            cooldownMin: 60,
            channelIds: ['c1'],
          },
          nonAlertResults,
          [],
          now,
        );
        expect(plan, `${contentMode}x${triggerMode}`).toHaveLength(0);
      }
    }
  });

  it('enforces cooldownMin suppression, repeatIntervalHr ongoing reminders, and lets recovery & severity escalation bypass cooldown', () => {
    const t0 = Date.parse('2026-12-07T04:00:00Z');
    const recentLogs: RecentNotificationLogInput[] = [
      {
        channelId: 'c1',
        nodeId: 'n1',
        alertType: 'node_result',
        status: 'sent',
        sentAt: t0,
      },
    ];

    // 1) Within 60min cooldown (30min elapsed) on ongoing abnormal in every_run -> suppressed_cooldown
    const withinCooldown = evaluateNotificationPolicyDetailed(
      {
        contentMode: 'abnormal_only',
        aggregationMode: 'per_node',
        triggerMode: 'every_run',
        cooldownMin: 60,
        repeatIntervalHr: 0,
        channelIds: ['c1', 'c2'],
      },
      [
        {
          nodeId: 'n1',
          status: 'endpoint_unreachable',
          prevStatus: 'endpoint_unreachable',
          statusChanged: false,
        },
      ],
      recentLogs,
      t0 + 30 * 60_000,
    );
    // c1 suppressed, c2 sent
    expect(withinCooldown.dispatches).toHaveLength(1);
    expect(withinCooldown.dispatches[0]?.channelId).toBe('c2');
    expect(withinCooldown.suppressed).toHaveLength(1);
    expect(withinCooldown.suppressed[0]).toMatchObject({
      channelId: 'c1',
      nodeId: 'n1',
      reason: 'suppressed_cooldown',
    });

    // Public evaluateNotificationPolicy returns [] when all channels are suppressed
    const silentAllSuppressed = evaluateNotificationPolicy(
      {
        contentMode: 'abnormal_only',
        aggregationMode: 'per_node',
        triggerMode: 'every_run',
        cooldownMin: 60,
        channelIds: ['c1'],
      },
      [
        {
          nodeId: 'n1',
          status: 'endpoint_unreachable',
          prevStatus: 'endpoint_unreachable',
          statusChanged: false,
        },
      ],
      recentLogs,
      t0 + 30 * 60_000,
    );
    expect(silentAllSuppressed).toHaveLength(0);

    // 2) After 60min cooldown elapsed -> allowed again in every_run
    const afterCooldown = evaluateNotificationPolicy(
      {
        contentMode: 'abnormal_only',
        aggregationMode: 'per_node',
        triggerMode: 'every_run',
        cooldownMin: 60,
        channelIds: ['c1'],
      },
      [
        {
          nodeId: 'n1',
          status: 'endpoint_unreachable',
          prevStatus: 'endpoint_unreachable',
          statusChanged: false,
        },
      ],
      recentLogs,
      t0 + 60 * 60_000,
    );
    expect(afterCooldown).toHaveLength(1);

    // 3) incident_and_recovery with repeatIntervalHr=4: silent at 3h, reminds at 4h
    const repeatPolicy: NotificationPolicyInput = {
      contentMode: 'abnormal_only',
      aggregationMode: 'per_node',
      triggerMode: 'incident_and_recovery',
      cooldownMin: 60,
      repeatIntervalHr: 4,
      channelIds: ['c1'],
    };
    expect(
      evaluateNotificationPolicy(
        repeatPolicy,
        [
          {
            nodeId: 'n1',
            status: 'endpoint_unreachable',
            prevStatus: 'endpoint_unreachable',
            statusChanged: false,
          },
        ],
        recentLogs,
        t0 + 3 * 3_600_000,
      ),
    ).toHaveLength(0);

    const reminder = evaluateNotificationPolicy(
      repeatPolicy,
      [
        {
          nodeId: 'n1',
          status: 'endpoint_unreachable',
          prevStatus: 'endpoint_unreachable',
          statusChanged: false,
        },
      ],
      recentLogs,
      t0 + 4 * 3_600_000,
    );
    expect(reminder).toHaveLength(1);
    expect(reminder[0]?.alertType).toBe('node_result');

    // 4) Recovery ALWAYS bypasses cooldown (only 10 min after fault sent)
    const recoveryBypass = evaluateNotificationPolicy(
      {
        contentMode: 'abnormal_only',
        aggregationMode: 'per_node',
        triggerMode: 'incident_and_recovery',
        cooldownMin: 60,
        channelIds: ['c1'],
      },
      [
        {
          nodeId: 'n1',
          status: 'healthy',
          prevStatus: 'endpoint_unreachable',
          statusChanged: true,
        },
      ],
      recentLogs,
      t0 + 10 * 60_000,
    );
    expect(recoveryBypass).toHaveLength(1);
    expect(recoveryBypass[0]?.alertType).toBe('recovery');

    // 5) Severity escalation (partial_degraded -> endpoint_unreachable) bypasses cooldown
    const escalationBypass = evaluateNotificationPolicy(
      {
        contentMode: 'abnormal_only',
        aggregationMode: 'per_node',
        triggerMode: 'incident_and_recovery',
        cooldownMin: 60,
        channelIds: ['c1'],
      },
      [
        {
          nodeId: 'n1',
          status: 'endpoint_unreachable',
          prevStatus: 'partial_degraded',
          statusChanged: true,
        },
      ],
      recentLogs,
      t0 + 10 * 60_000,
    );
    expect(escalationBypass).toHaveLength(1);
    expect(escalationBypass[0]?.alertType).toBe('node_result');
  });

  it('evaluates overnight quiet hours in Asia/Shanghai, suppresses during quiet window, and builds morning digest & system alerts', () => {
    const qh = {
      enabled: true,
      start: '23:00',
      end: '08:00',
      timezone: 'Asia/Shanghai',
      morningDigest: true,
    };

    // Asia/Shanghai is UTC+8:
    // 14:59Z = 22:59 CST (outside)
    expect(isInQuietHours(qh, Date.parse('2026-12-07T14:59:00Z'))).toBe(false);
    // 15:00Z = 23:00 CST (inside)
    expect(isInQuietHours(qh, Date.parse('2026-12-07T15:00:00Z'))).toBe(true);
    // 19:30Z = 03:30 CST (inside)
    expect(isInQuietHours(qh, Date.parse('2026-12-07T19:30:00Z'))).toBe(true);
    // 23:59Z = 07:59 CST (inside)
    expect(isInQuietHours(qh, Date.parse('2026-12-07T23:59:00Z'))).toBe(true);
    // 00:00Z next day = 08:00 CST (outside)
    expect(isInQuietHours(qh, Date.parse('2026-12-08T00:00:00Z'))).toBe(false);

    // Same-day window 01:00-06:00
    const sameDayQh = { enabled: true, start: '01:00', end: '06:00', timezone: 'UTC' };
    expect(isInQuietHours(sameDayQh, Date.parse('2026-12-07T00:59:00Z'))).toBe(false);
    expect(isInQuietHours(sameDayQh, Date.parse('2026-12-07T03:00:00Z'))).toBe(true);
    expect(isInQuietHours(sameDayQh, Date.parse('2026-12-07T06:00:00Z'))).toBe(false);

    // Disabled quiet hours
    expect(isInQuietHours({ ...qh, enabled: false }, Date.parse('2026-12-07T19:30:00Z'))).toBe(false);

    // Policy evaluation during quiet hours -> suppressed_quiet
    const quietNow = Date.parse('2026-12-07T19:30:00Z'); // 03:30 CST
    const policy: NotificationPolicyInput = {
      contentMode: 'abnormal_only',
      aggregationMode: 'batch_summary',
      triggerMode: 'incident_and_recovery',
      cooldownMin: 60,
      quietHours: qh,
      systemAlertsEnabled: true,
      channelIds: ['c1'],
    };

    const detailed = evaluateNotificationPolicyDetailed(
      policy,
      [
        {
          nodeId: 'n1',
          nodeName: 'HK-Edge-01',
          host: 'hk1.example.com',
          port: 443,
          status: 'endpoint_unreachable',
          prevStatus: 'healthy',
          statusChanged: true,
          explanationText: '端点连接失败：有效 TCP 探针总成功率 0%',
        },
      ],
      [],
      quietNow,
    );
    expect(detailed.dispatches).toHaveLength(0);
    expect(detailed.suppressed).toHaveLength(1);
    expect(detailed.suppressed[0]?.reason).toBe('suppressed_quiet');

    // Morning digest helper
    const digest = buildMorningDigest(detailed.suppressed);
    expect(digest).not.toBeNull();
    expect(digest?.title).toContain('早间汇总');
    expect(digest?.content).toContain('HK-Edge-01');
    expect(digest?.content).toContain('端点连接失败');
    expect(buildMorningDigest([])).toBeNull();

    // System alerts (provider outage / quota exhausted / CF Free > 85%)
    const sysDispatches = buildSystemAlertDispatch(
      policy,
      {
        kind: 'cf_free_quota_warning',
        title: 'Cloudflare Free 配额预警',
        message: 'D1 日写入预估达到 88%，超过 85% 警戒线',
        severity: 'warning',
      },
      quietNow,
    );
    expect(sysDispatches).toHaveLength(1);
    expect(sysDispatches[0]?.alertType).toBe('system_alert');
    expect(sysDispatches[0]?.nodeId).toBeNull();
    expect(sysDispatches[0]?.content).toContain('88%');

    // Respects systemAlertsEnabled = false
    const disabledSys = buildSystemAlertDispatch(
      { ...policy, systemAlertsEnabled: false },
      {
        kind: 'provider_circuit_open',
        title: '供应商熔断',
        message: 'Globalping 连续失败触发熔断',
        severity: 'critical',
      },
      quietNow,
    );
    expect(disabledSys).toHaveLength(0);
  });
});

describe('notifications helpers (splitMessageByLimit, computeFeishuSign, renderRestrictedTemplate)', () => {
  it('splits oversized Telegram messages <= 4096 chars without breaking lines and preserves surrogate pairs', () => {
    const lines = Array.from({ length: 200 }, (_, i) => `Node-${i}: 端点连接失败（连续2轮）`);
    const text = lines.join('\n');
    const chunks = splitMessageByLimit(text, 4096);

    expect(chunks.length).toBeGreaterThan(1);
    expect(chunks.every((c) => c.length <= 4096)).toBe(true);
    // Every original line should appear intact without mid-line split
    expect(chunks.join('\n')).toBe(text);

    // Oversized single line with 2-code-unit emoji surrogate pairs
    const emojiLine = '🔴'.repeat(2100); // 4200 UTF-16 code units
    const emojiChunks = splitMessageByLimit(emojiLine, 4095, 'chars'); // odd limit tests surrogate pair boundary!
    expect(emojiChunks.length).toBe(2);
    expect(emojiChunks.every((c) => c.length <= 4095)).toBe(true);
    // No broken lone surrogates
    expect(emojiChunks.every((c) => !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(c))).toBe(true);
    expect(emojiChunks.join('')).toBe(emojiLine);
  });

  it('splits oversized WeCom messages <= 4096 UTF-8 bytes without breaking lines or multi-byte CJK chars', () => {
    // Each CJK char is 3 UTF-8 bytes; 100 lines * ~60 bytes > 4096 bytes
    const lines = Array.from({ length: 120 }, (_, i) => `节点-${i}：疑似跨境访问受限，海外正常但大陆三网失败`);
    const text = lines.join('\n');
    const chunks = splitMessageByLimit(text, 4096, 'bytes');

    expect(chunks.length).toBeGreaterThan(1);
    expect(chunks.every((c) => utf8Encoder.encode(c).byteLength <= 4096)).toBe(true);
    expect(chunks.join('\n')).toBe(text);

    // Oversized single line of CJK + 4-byte emoji with awkward byte boundary (e.g. 10 bytes)
    const singleCjkLine = '测🔴试节点异常状态报告';
    const smallChunks = splitMessageByLimit(singleCjkLine, 10, 'bytes');
    expect(smallChunks.every((c) => utf8Encoder.encode(c).byteLength <= 10)).toBe(true);
    expect(smallChunks.join('')).toBe(singleCjkLine);
  });

  it('computes exact Feishu custom bot webhook v2 HMAC-SHA256 base64 signature', async () => {
    const timestamp = '1700000000';
    const secret = 'my_secret';
    const sig = await computeFeishuSign(timestamp, secret);

    // Independent WebCrypto verification of Feishu spec: HMAC-SHA256(key = `${ts}\n${secret}`, data = '')
    const key = await crypto.subtle.importKey(
      'raw',
      utf8Encoder.encode(`${timestamp}\n${secret}`),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign'],
    );
    const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, new Uint8Array(0)));
    const expected = btoa(String.fromCharCode(...mac));

    expect(sig).toBe(expected);
    expect(sig.length).toBe(44);
  });

  it('renders restricted {{var}} templates safely with optional JSON escaping and blocks prototype traversal', () => {
    const rendered = renderRestrictedTemplate(
      '{"title":"{{title}}","body":"{{content}}","proto":"{{__proto__}}","ctor":"{{constructor}}","ts":"{{toString}}","missing":"{{unknown}}"}',
      {
        title: 'Node "HK-1" Alert',
        content: 'Line 1\nLine 2 \\ path',
      },
      { jsonEscape: true },
    );

    const parsed = JSON.parse(rendered) as Record<string, string>;
    expect(parsed.title).toBe('Node "HK-1" Alert');
    expect(parsed.body).toBe('Line 1\nLine 2 \\ path');
    expect(parsed.proto).toBe('');
    expect(parsed.ctor).toBe('');
    expect(parsed.ts).toBe('');
    expect(parsed.missing).toBe('');
  });
});

describe('notifications channel adapters (all 6 families + SSRF + secret scrubbing)', () => {
  const sampleMsg: NotificationMessage = {
    title: 'NodeCheck 节点告警',
    content: 'HK-01 (hk.example.com:443) 端点连接失败',
    alertType: 'node_result',
    severity: 'critical',
    templateVars: {
      nodeId: 'n1',
      nodeName: 'HK-01',
      status: 'endpoint_unreachable',
    },
  };

  it('sends Telegram messages with 4096-char auto-chunking and never leaks botToken on errors', async () => {
    const requests: Array<{ url: string; body: Record<string, unknown> }> = [];
    const botToken = '123456789:AAH_SUPER_SECRET_BOT_TOKEN_XYZ';
    const longContent = Array.from({ length: 200 }, (_, i) => `Node-${i}: 端点连接失败（连续2轮）`).join('\n');

    const okResult = await sendNotificationToChannel(
      {
        id: 'ch_tg',
        channelType: 'telegram',
        config: { botToken, chatId: '-1001234567890' },
      },
      { title: '告警汇总', content: longContent },
      {
        fetchImpl: async (input, init) => {
          requests.push({
            url: String(input),
            body: JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>,
          });
          return Response.json({ ok: true, result: { message_id: requests.length } });
        },
      },
    );

    expect(okResult.ok).toBe(true);
    expect(okResult.chunksSent).toBeGreaterThan(1);
    expect(requests.length).toBe(okResult.chunksSent);
    expect(requests[0]?.url).toBe(`https://api.telegram.org/bot${botToken}/sendMessage`);
    expect(requests.every((r) => String(r.body.text).length <= 4096)).toBe(true);

    // Error path: fetch throws error containing full URL with botToken -> MUST scrub token!
    const failResult = await sendNotificationToChannel(
      {
        id: 'ch_tg',
        channelType: 'telegram',
        config: { botToken, chatId: '-1001234567890' },
      },
      sampleMsg,
      {
        fetchImpl: async (input) => {
          throw new Error(`Network failure calling ${String(input)} with token ${botToken}`);
        },
      },
    );
    expect(failResult.ok).toBe(false);
    expect(failResult.errorMessage).toBeDefined();
    expect(failResult.errorMessage).not.toContain(botToken);
    expect(failResult.errorMessage).not.toContain('AAH_SUPER_SECRET');
  });

  it('sends Feishu webhook with HMAC-SHA256 timestamp + sign and blocks SSRF URLs', async () => {
    const nowMs = 1_700_000_000_000;
    const secret = 'feishu_signing_secret_123';
    let sentBody: Record<string, unknown> | null = null;

    const okResult = await sendNotificationToChannel(
      {
        id: 'ch_feishu',
        channelType: 'feishu',
        config: {
          webhookUrl: 'https://open.feishu.cn/open-apis/bot/v2/hook/test-hook-id',
          secret,
        },
      },
      sampleMsg,
      {
        nowMs,
        fetchImpl: async (_input, init) => {
          sentBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
          return Response.json({ code: 0, msg: 'success' });
        },
      },
    );

    expect(okResult.ok).toBe(true);
    expect(sentBody).not.toBeNull();
    expect(sentBody?.['timestamp']).toBe('1700000000');
    expect(sentBody?.['sign']).toBe(await computeFeishuSign('1700000000', secret));

    // SSRF guard on private IP
    const ssrfResult = await sendNotificationToChannel(
      {
        id: 'ch_feishu_bad',
        channelType: 'feishu',
        config: { webhookUrl: 'http://10.0.0.5/hook' },
      },
      sampleMsg,
      {
        fetchImpl: async () => {
          throw new Error('Should not have called fetch on private IP');
        },
      },
    );
    expect(ssrfResult.ok).toBe(false);
    expect(ssrfResult.errorCode).toBe('SSRF_BLOCKED');
  });

  it('sends WeCom webhook with 4096 UTF-8 byte splitting and SSRF protection', async () => {
    const chunksSentBodies: string[] = [];
    const cjkLong = Array.from({ length: 120 }, (_, i) => `节点-${i}：疑似跨境访问受限，海外正常但大陆三网失败`).join('\n');

    const okResult = await sendNotificationToChannel(
      {
        id: 'ch_wecom',
        channelType: 'wecom',
        config: {
          webhookUrl: 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=wecom_secret_key_999',
        },
      },
      { title: 'WeCom 告警', content: cjkLong },
      {
        fetchImpl: async (_input, init) => {
          const body = JSON.parse(String(init?.body ?? '{}')) as { text: { content: string } };
          chunksSentBodies.push(body.text.content);
          return Response.json({ errcode: 0, errmsg: 'ok' });
        },
      },
    );

    expect(okResult.ok).toBe(true);
    expect(okResult.chunksSent).toBeGreaterThan(1);
    expect(chunksSentBodies.every((c) => utf8Encoder.encode(c).byteLength <= 4096)).toBe(true);

    // Error scrubs ?key= secret
    const errResult = await sendNotificationToChannel(
      {
        id: 'ch_wecom',
        channelType: 'wecom',
        config: {
          webhookUrl: 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=wecom_secret_key_999',
        },
      },
      sampleMsg,
      {
        fetchImpl: async (input) => {
          throw new Error(`POST failed: ${String(input)}`);
        },
      },
    );
    expect(errResult.ok).toBe(false);
    expect(errResult.errorMessage).not.toContain('wecom_secret_key_999');
  });

  it('sends PushPlus notifications and scrubs token on error', async () => {
    let capturedBody: Record<string, unknown> | null = null;
    const token = 'pushplus_super_secret_token_abc';

    const okResult = await sendNotificationToChannel(
      {
        id: 'ch_pp',
        channelType: 'pushplus',
        config: { token, template: 'markdown' },
      },
      sampleMsg,
      {
        fetchImpl: async (input, init) => {
          expect(String(input)).toBe('https://www.pushplus.plus/send');
          capturedBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
          return Response.json({ code: 200, msg: '请求成功', data: 'ok' });
        },
      },
    );

    expect(okResult.ok).toBe(true);
    expect(capturedBody).toMatchObject({
      token,
      title: sampleMsg.title,
      content: sampleMsg.content,
      template: 'markdown',
    });

    const failResult = await sendNotificationToChannel(
      {
        id: 'ch_pp',
        channelType: 'pushplus',
        config: { token },
      },
      sampleMsg,
      {
        fetchImpl: async () => Response.json({ code: 999, msg: `Invalid token ${token}` }),
      },
    );
    expect(failResult.ok).toBe(false);
    expect(failResult.errorMessage).not.toContain(token);
  });

  it('supports all three Email backends: email_cf, email_resend, email_brevo', async () => {
    // 1) email_cf with binding
    const cfSent: unknown[] = [];
    const cfOk = await sendNotificationToChannel(
      {
        id: 'ch_email_cf',
        channelType: 'email_cf',
        config: { from: 'alerts@nodecheck.example', to: 'ops@nodecheck.example' },
      },
      sampleMsg,
      {
        emailBinding: {
          async send(msg) {
            cfSent.push(msg);
          },
        },
      },
    );
    expect(cfOk.ok).toBe(true);
    expect(cfSent).toHaveLength(1);

    // 1b) email_cf without binding -> clear error
    const cfMissing = await sendNotificationToChannel(
      {
        id: 'ch_email_cf',
        channelType: 'email_cf',
        config: { from: 'alerts@nodecheck.example', to: 'ops@nodecheck.example' },
      },
      sampleMsg,
      {},
    );
    expect(cfMissing.ok).toBe(false);
    expect(cfMissing.errorCode).toBe('EMAIL_BINDING_UNAVAILABLE');

    // 2) email_resend
    let resendAuth = '';
    const resendKey = 're_secret_key_123456';
    const resendOk = await sendNotificationToChannel(
      {
        id: 'ch_email_resend',
        channelType: 'email_resend',
        config: { apiKey: resendKey, from: 'alerts@nodecheck.example', to: 'ops@nodecheck.example' },
      },
      sampleMsg,
      {
        fetchImpl: async (input, init) => {
          expect(String(input)).toBe('https://api.resend.com/emails');
          resendAuth = new Headers(init?.headers).get('authorization') ?? '';
          return Response.json({ id: 'email_123' }, { status: 200 });
        },
      },
    );
    expect(resendOk.ok).toBe(true);
    expect(resendAuth).toBe(`Bearer ${resendKey}`);

    // 3) email_brevo
    let brevoKeyHeader = '';
    const brevoKey = 'xkeysib-secret-brevo-987654';
    const brevoOk = await sendNotificationToChannel(
      {
        id: 'ch_email_brevo',
        channelType: 'email_brevo',
        config: {
          apiKey: brevoKey,
          from: 'alerts@nodecheck.example',
          fromName: 'NodeCheck',
          to: ['ops@nodecheck.example'],
        },
      },
      sampleMsg,
      {
        fetchImpl: async (input, init) => {
          expect(String(input)).toBe('https://api.brevo.com/v3/smtp/email');
          brevoKeyHeader = new Headers(init?.headers).get('api-key') ?? '';
          return Response.json({ messageId: '<msg@brevo>' }, { status: 201 });
        },
      },
    );
    expect(brevoOk.ok).toBe(true);
    expect(brevoKeyHeader).toBe(brevoKey);
  });

  it('sends Generic Webhook with restricted {{var}} JSON template and blocks private IPs & SSRF redirects to 169.254.169.254', async () => {
    let sentBody = '';
    let sentHeader = '';

    const okResult = await sendNotificationToChannel(
      {
        id: 'ch_hook',
        channelType: 'webhook',
        config: {
          url: 'https://hooks.example.com/notify',
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Node-Status': '{{status}}',
          },
          bodyTemplate: '{"event":"{{title}}","detail":"{{content}}","node":"{{nodeName}}"}',
        },
      },
      {
        ...sampleMsg,
        title: 'Alert "Quote"',
        content: 'Line1\nLine2',
      },
      {
        fetchImpl: async (_input, init) => {
          sentBody = String(init?.body ?? '');
          sentHeader = new Headers(init?.headers).get('x-node-status') ?? '';
          return new Response('ok', { status: 200 });
        },
      },
    );

    expect(okResult.ok).toBe(true);
    expect(sentHeader).toBe('endpoint_unreachable');
    expect(JSON.parse(sentBody)).toEqual({
      event: 'Alert "Quote"',
      detail: 'Line1\nLine2',
      node: 'HK-01',
    });

    // Direct private IP blocked
    const privateRes = await sendNotificationToChannel(
      {
        id: 'ch_hook_priv',
        channelType: 'webhook',
        config: { url: 'http://127.0.0.1:8080/internal' },
      },
      sampleMsg,
      {
        fetchImpl: async () => {
          throw new Error('fetch should not be invoked');
        },
      },
    );
    expect(privateRes.ok).toBe(false);
    expect(privateRes.errorCode).toBe('SSRF_BLOCKED');

    // Redirect to AWS metadata IP 169.254.169.254 blocked!
    let fetchCalls = 0;
    const redirectRes = await sendNotificationToChannel(
      {
        id: 'ch_hook_redir',
        channelType: 'webhook',
        config: { url: 'https://hooks.example.com/redirect-trap' },
      },
      sampleMsg,
      {
        fetchImpl: async () => {
          fetchCalls += 1;
          return new Response(null, {
            status: 302,
            headers: { location: 'http://169.254.169.254/latest/meta-data/' },
          });
        },
      },
    );
    expect(redirectRes.ok).toBe(false);
    expect(redirectRes.errorCode).toBe('SSRF_BLOCKED');
    expect(fetchCalls).toBe(1);
  });

  it('supports extensible channel registration (for future apprise adapter in Task 14)', async () => {
    const calledWith: NotificationChannelDescriptor[] = [];
    registerChannelSender('custom_test_channel', async (channel) => {
      calledWith.push(channel);
      return {
        ok: true,
        channelId: channel.id,
        channelType: channel.channelType,
        chunksSent: 1,
      };
    });

    const res = await sendNotificationToChannel(
      { id: 'ch_ext', channelType: 'custom_test_channel', config: { endpoint: 'https://example.com' } },
      sampleMsg,
    );
    expect(res.ok).toBe(true);
    expect(calledWith).toHaveLength(1);
    expect(calledWith[0]?.id).toBe('ch_ext');
  });
});

describe('handleNotifyMessage end-to-end Miniflare D1 integration', () => {
  beforeEach(async () => {
    await resetDb();
  });

  it('decrypts channels, dispatches notifications, enforces duplicate queue_notify idempotency, records suppressed_cooldown & suppressed_quiet, and lets recovery bypass cooldown', async () => {
    const db = createDb(env.DB);
    const t0 = Date.parse('2026-12-07T04:00:00Z'); // 12:00 Asia/Shanghai (outside quiet hours)

    // Seed node
    await db.insert(nodes).values({
      id: 'node_1',
      name: 'HK-Core-01',
      host: 'hk1.example.com',
      port: 443,
      endpointKey: 'hk1.example.com:443',
      identityKey: 'id_hk1',
      transportFamily: 'tcp',
      probeCapability: 'tcp_supported',
      sourceType: 'manual',
      createdAt: t0,
      updatedAt: t0,
    });

    // Encrypt channel configs with record-scoped AAD `notification_channels:${id}:config`
    const tgToken = '999888777:AA_D1_INTEGRATION_SECRET_TOKEN';
    const tgConfigEnc = await encryptSecret(
      env.APP_MASTER_KEY,
      JSON.stringify({ botToken: tgToken, chatId: '-100999' }),
      'notification_channels:ch_tg_1:config',
    );
    const feishuSecret = 'd1_feishu_secret';
    const feishuConfigEnc = await encryptSecret(
      env.APP_MASTER_KEY,
      JSON.stringify({
        webhookUrl: 'https://open.feishu.cn/open-apis/bot/v2/hook/d1-hook',
        secret: feishuSecret,
      }),
      'notification_channels:ch_fs_1:config',
    );

    await db.insert(notificationChannels).values([
      {
        id: 'ch_tg_1',
        name: 'Ops Telegram',
        channelType: 'telegram',
        enabled: 1,
        configEncrypted: tgConfigEnc,
        createdAt: t0,
        updatedAt: t0,
      },
      {
        id: 'ch_fs_1',
        name: 'Ops Feishu',
        channelType: 'feishu',
        enabled: 1,
        configEncrypted: feishuConfigEnc,
        createdAt: t0,
        updatedAt: t0,
      },
    ]);

    // Policy: abnormal_only, batch_summary, every_run, cooldown 60min, quiet 23:00-08:00 Asia/Shanghai
    await db.insert(notificationPolicies).values({
      id: 'pol_1',
      name: 'Default Ops Policy',
      channelIdsJson: JSON.stringify(['ch_tg_1', 'ch_fs_1']),
      contentMode: 'abnormal_only',
      aggregationMode: 'batch_summary',
      triggerMode: 'every_run',
      cooldownMin: 60,
      repeatIntervalHr: 0,
      quietHoursJson: JSON.stringify({
        enabled: true,
        start: '23:00',
        end: '08:00',
        timezone: 'Asia/Shanghai',
        morningDigest: true,
      }),
      systemAlertsEnabled: 1,
      createdAt: t0,
      updatedAt: t0,
    });

    await db.insert(checkPlans).values({
      id: 'plan_1',
      name: 'Main Plan',
      enabled: 1,
      targetSelectorJson: '{"all":true}',
      cronExpr: '*/15 * * * *',
      timezone: 'Asia/Shanghai',
      stagesConfigJson: '{"primary":[],"review":[]}',
      pollingConfigJson: '{}',
      thresholdsJson: '{}',
      notificationPolicyId: 'pol_1',
      createdAt: t0,
      updatedAt: t0,
    });

    // Batch 1 (t0): node_1 becomes endpoint_unreachable
    await db.insert(checkBatches).values({
      id: 'batch_1',
      planId: 'plan_1',
      triggerType: 'scheduled',
      mutateHysteresis: 1,
      sendNotifications: 1,
      scheduledForUtc: t0,
      status: 'completed',
      currentStage: 'done',
      ruleVersion: 'v1.0',
      snapshotJson: JSON.stringify({ planName: 'Main Plan', notificationPolicyId: 'pol_1' }),
      deadlineAt: t0 + 300_000,
      startedAt: t0,
      finishedAt: t0 + 10_000,
    });

    await db.insert(nodeBatchSummaries).values({
      id: 'nbs_1',
      batchId: 'batch_1',
      planId: 'plan_1',
      nodeId: 'node_1',
      status: 'endpoint_unreachable',
      ruleVersion: 'v1.0',
      cnTcpSuccessRate: 0,
      overseasTcpSuccessRate: 0,
      explanationText: '端点连接失败：有效 TCP 探针总成功率 0%',
      createdAt: t0 + 10_000,
    });

    const deliveredUrls: string[] = [];
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      deliveredUrls.push(url);
      if (url.includes('telegram.org')) {
        return Response.json({ ok: true, result: { message_id: 1 } });
      }
      return Response.json({ code: 0, msg: 'success' });
    };

    const payload1: QueueNotifyPayload = {
      type: 'queue_notify',
      batchId: 'batch_1',
      planId: 'plan_1',
      notificationPolicyId: 'pol_1',
    };

    // 1) First delivery -> sends to both Telegram & Feishu
    await handleNotifyMessage(env, payload1, { nowMs: t0 + 11_000, fetchImpl: mockFetch });
    expect(deliveredUrls).toHaveLength(2);
    expect(deliveredUrls.some((u) => u.includes('api.telegram.org'))).toBe(true);
    expect(deliveredUrls.some((u) => u.includes('open.feishu.cn'))).toBe(true);

    const logsAfterBatch1 = await db
      .select()
      .from(notificationLogs)
      .where(eq(notificationLogs.batchId, 'batch_1'))
      .all();
    expect(logsAfterBatch1).toHaveLength(2);
    expect(logsAfterBatch1.every((l) => l.status === 'sent')).toBe(true);

    // 2) Duplicate queue_notify redelivery for batch_1 -> IDEMPOTENT (0 additional HTTP sends, 0 duplicate rows!)
    await handleNotifyMessage(env, payload1, { nowMs: t0 + 15_000, fetchImpl: mockFetch });
    expect(deliveredUrls).toHaveLength(2);
    const logsAfterReplay = await db
      .select()
      .from(notificationLogs)
      .where(eq(notificationLogs.batchId, 'batch_1'))
      .all();
    expect(logsAfterReplay).toHaveLength(2);

    // 3) Batch 2 (15 min later, still abnormal) -> suppressed_cooldown on both channels!
    const t2 = t0 + 15 * 60_000;
    await db.insert(checkBatches).values({
      id: 'batch_2',
      planId: 'plan_1',
      triggerType: 'scheduled',
      mutateHysteresis: 1,
      sendNotifications: 1,
      scheduledForUtc: t2,
      status: 'completed',
      currentStage: 'done',
      ruleVersion: 'v1.0',
      snapshotJson: JSON.stringify({ planName: 'Main Plan', notificationPolicyId: 'pol_1' }),
      deadlineAt: t2 + 300_000,
      startedAt: t2,
      finishedAt: t2 + 10_000,
    });
    await db.insert(nodeBatchSummaries).values({
      id: 'nbs_2',
      batchId: 'batch_2',
      planId: 'plan_1',
      nodeId: 'node_1',
      status: 'endpoint_unreachable',
      ruleVersion: 'v1.0',
      cnTcpSuccessRate: 0,
      overseasTcpSuccessRate: 0,
      explanationText: '端点连接失败：持续异常',
      createdAt: t2 + 10_000,
    });

    await handleNotifyMessage(
      env,
      { type: 'queue_notify', batchId: 'batch_2', planId: 'plan_1', notificationPolicyId: 'pol_1' },
      { nowMs: t2 + 11_000, fetchImpl: mockFetch },
    );
    expect(deliveredUrls).toHaveLength(2); // No new HTTP sends!
    const logsBatch2 = await db
      .select()
      .from(notificationLogs)
      .where(eq(notificationLogs.batchId, 'batch_2'))
      .all();
    expect(logsBatch2).toHaveLength(2);
    expect(logsBatch2.every((l) => l.status === 'suppressed_cooldown')).toBe(true);

    // 4) Batch 3 during quiet hours (2026-12-07T19:00:00Z = 03:00 CST, well past 60m cooldown) -> suppressed_quiet!
    const t3 = Date.parse('2026-12-07T19:00:00Z');
    await db.insert(checkBatches).values({
      id: 'batch_3',
      planId: 'plan_1',
      triggerType: 'scheduled',
      mutateHysteresis: 1,
      sendNotifications: 1,
      scheduledForUtc: t3,
      status: 'completed',
      currentStage: 'done',
      ruleVersion: 'v1.0',
      snapshotJson: JSON.stringify({ planName: 'Main Plan', notificationPolicyId: 'pol_1' }),
      deadlineAt: t3 + 300_000,
      startedAt: t3,
      finishedAt: t3 + 10_000,
    });
    await db.insert(nodeBatchSummaries).values({
      id: 'nbs_3',
      batchId: 'batch_3',
      planId: 'plan_1',
      nodeId: 'node_1',
      status: 'endpoint_unreachable',
      ruleVersion: 'v1.0',
      cnTcpSuccessRate: 0,
      overseasTcpSuccessRate: 0,
      explanationText: '端点连接失败：夜间持续异常',
      createdAt: t3 + 10_000,
    });

    await handleNotifyMessage(
      env,
      { type: 'queue_notify', batchId: 'batch_3', planId: 'plan_1', notificationPolicyId: 'pol_1' },
      { nowMs: t3 + 11_000, fetchImpl: mockFetch },
    );
    expect(deliveredUrls).toHaveLength(2);
    const logsBatch3 = await db
      .select()
      .from(notificationLogs)
      .where(eq(notificationLogs.batchId, 'batch_3'))
      .all();
    expect(logsBatch3).toHaveLength(2);
    expect(logsBatch3.every((l) => l.status === 'suppressed_quiet')).toBe(true);

    // 5) Switch policy to incident_and_recovery and test recovery bypassing cooldown
    await db
      .update(notificationPolicies)
      .set({ triggerMode: 'incident_and_recovery' })
      .where(eq(notificationPolicies.id, 'pol_1'));

    const t4 = Date.parse('2026-12-08T01:00:00Z'); // 09:00 CST (outside quiet hours)
    await db.insert(checkBatches).values({
      id: 'batch_4',
      planId: 'plan_1',
      triggerType: 'scheduled',
      mutateHysteresis: 1,
      sendNotifications: 1,
      scheduledForUtc: t4,
      status: 'completed',
      currentStage: 'done',
      ruleVersion: 'v1.0',
      snapshotJson: JSON.stringify({ planName: 'Main Plan', notificationPolicyId: 'pol_1' }),
      deadlineAt: t4 + 300_000,
      startedAt: t4,
      finishedAt: t4 + 10_000,
    });
    await db.insert(nodeBatchSummaries).values({
      id: 'nbs_4',
      batchId: 'batch_4',
      planId: 'plan_1',
      nodeId: 'node_1',
      status: 'healthy',
      ruleVersion: 'v1.0',
      cnTcpSuccessRate: 100,
      overseasTcpSuccessRate: 100,
      explanationText: '节点正常：已恢复',
      createdAt: t4 + 10_000,
    });

    await handleNotifyMessage(
      env,
      { type: 'queue_notify', batchId: 'batch_4', planId: 'plan_1', notificationPolicyId: 'pol_1' },
      { nowMs: t4 + 11_000, fetchImpl: mockFetch },
    );
    expect(deliveredUrls).toHaveLength(4);
    const logsBatch4 = await db
      .select()
      .from(notificationLogs)
      .where(eq(notificationLogs.batchId, 'batch_4'))
      .all();
    expect(logsBatch4).toHaveLength(2);
    expect(logsBatch4.every((l) => l.status === 'sent' && l.alertType === 'recovery')).toBe(true);

    // 6) Verify opts.notificationDeliverer override still works cleanly
    let customDelivererCalled = false;
    await handleNotifyMessage(env, payload1, {
      nowMs: t4 + 20_000,
      notificationDeliverer: async () => {
        customDelivererCalled = true;
      },
    });
    expect(customDelivererCalled).toBe(true);
  });

  it('persists scrubbed failed log when one channel errors while still delivering to healthy channels', async () => {
    const db = createDb(env.DB);
    const t0 = Date.parse('2026-12-07T04:00:00Z');

    await db.insert(nodes).values({
      id: 'node_err',
      name: 'US-01',
      host: 'us1.example.com',
      port: 443,
      endpointKey: 'us1.example.com:443',
      identityKey: 'id_us1',
      transportFamily: 'tcp',
      probeCapability: 'tcp_supported',
      sourceType: 'manual',
      createdAt: t0,
      updatedAt: t0,
    });

    const secretBotToken = '555666:SECRET_TOKEN_MUST_NOT_LEAK_TO_D1';
    await db.insert(notificationChannels).values([
      {
        id: 'ch_fail_tg',
        name: 'Broken Telegram',
        channelType: 'telegram',
        enabled: 1,
        configEncrypted: await encryptSecret(
          env.APP_MASTER_KEY,
          JSON.stringify({ botToken: secretBotToken, chatId: '123' }),
          'notification_channels:ch_fail_tg:config',
        ),
        createdAt: t0,
        updatedAt: t0,
      },
      {
        id: 'ch_ok_pp',
        name: 'Working PushPlus',
        channelType: 'pushplus',
        enabled: 1,
        configEncrypted: await encryptSecret(
          env.APP_MASTER_KEY,
          JSON.stringify({ token: 'pp_ok_token' }),
          'notification_channels:ch_ok_pp:config',
        ),
        createdAt: t0,
        updatedAt: t0,
      },
    ]);

    await db.insert(notificationPolicies).values({
      id: 'pol_partial',
      name: 'Partial Failure Policy',
      channelIdsJson: JSON.stringify(['ch_fail_tg', 'ch_ok_pp']),
      contentMode: 'abnormal_only',
      aggregationMode: 'per_node',
      triggerMode: 'incident_and_recovery',
      cooldownMin: 60,
      repeatIntervalHr: 0,
      systemAlertsEnabled: 1,
      createdAt: t0,
      updatedAt: t0,
    });

    await db.insert(checkBatches).values({
      id: 'batch_partial',
      planId: null,
      triggerType: 'scheduled',
      mutateHysteresis: 1,
      sendNotifications: 1,
      scheduledForUtc: t0,
      status: 'completed',
      currentStage: 'done',
      ruleVersion: 'v1.0',
      snapshotJson: JSON.stringify({ notificationPolicyId: 'pol_partial' }),
      deadlineAt: t0 + 300_000,
      startedAt: t0,
      finishedAt: t0 + 1_000,
    });

    await db.insert(nodeBatchSummaries).values({
      id: 'nbs_partial',
      batchId: 'batch_partial',
      planId: null,
      nodeId: 'node_err',
      status: 'endpoint_unreachable',
      ruleVersion: 'v1.0',
      explanationText: '端点连接失败',
      createdAt: t0 + 1_000,
    });

    await handleNotifyMessage(
      env,
      { type: 'queue_notify', batchId: 'batch_partial', notificationPolicyId: 'pol_partial' },
      {
        nowMs: t0 + 2_000,
        fetchImpl: async (input) => {
          const url = String(input);
          if (url.includes('telegram.org')) {
            throw new Error(`Connection refused to ${url}`);
          }
          return Response.json({ code: 200, msg: 'ok' });
        },
      },
    );

    const logs = await db
      .select()
      .from(notificationLogs)
      .where(eq(notificationLogs.batchId, 'batch_partial'))
      .all();
    expect(logs).toHaveLength(2);
    const tgLog = logs.find((l) => l.channelId === 'ch_fail_tg');
    const ppLog = logs.find((l) => l.channelId === 'ch_ok_pp');
    expect(tgLog?.status).toBe('failed');
    expect(tgLog?.errorMessage).toBeTruthy();
    expect(tgLog?.errorMessage).not.toContain(secretBotToken);
    expect(ppLog?.status).toBe('sent');
  });

  it('does not poison per-node fault cooldown for healthy bystander nodes in all_nodes batch_summary', async () => {
    const db = createDb(env.DB);
    const t0 = Date.parse('2026-12-07T04:00:00Z');

    await db.insert(nodes).values([
      {
        id: 'n_a',
        name: 'Node-A',
        host: 'a.example.com',
        port: 443,
        endpointKey: 'a.example.com:443',
        identityKey: 'id_a',
        transportFamily: 'tcp',
        probeCapability: 'tcp_supported',
        sourceType: 'manual',
        createdAt: t0,
        updatedAt: t0,
      },
      {
        id: 'n_b',
        name: 'Node-B',
        host: 'b.example.com',
        port: 443,
        endpointKey: 'b.example.com:443',
        identityKey: 'id_b',
        transportFamily: 'tcp',
        probeCapability: 'tcp_supported',
        sourceType: 'manual',
        createdAt: t0,
        updatedAt: t0,
      },
    ]);

    await db.insert(notificationChannels).values({
      id: 'ch_all_hook',
      name: 'All Nodes Webhook',
      channelType: 'webhook',
      enabled: 1,
      configEncrypted: await encryptSecret(
        env.APP_MASTER_KEY,
        JSON.stringify({ url: 'https://hooks.example.com/all-nodes' }),
        'notification_channels:ch_all_hook:config',
      ),
      createdAt: t0,
      updatedAt: t0,
    });

    await db.insert(notificationPolicies).values({
      id: 'pol_all_nodes',
      name: 'All Nodes Incident Policy',
      channelIdsJson: JSON.stringify(['ch_all_hook']),
      contentMode: 'all_nodes',
      aggregationMode: 'batch_summary',
      triggerMode: 'incident_and_recovery',
      cooldownMin: 60,
      repeatIntervalHr: 0,
      systemAlertsEnabled: 1,
      createdAt: t0,
      updatedAt: t0,
    });

    await db.insert(checkPlans).values({
      id: 'plan_all',
      name: 'All Plan',
      enabled: 1,
      targetSelectorJson: '{"all":true}',
      cronExpr: '*/10 * * * *',
      timezone: 'Asia/Shanghai',
      stagesConfigJson: '{"primary":[],"review":[]}',
      pollingConfigJson: '{}',
      thresholdsJson: '{}',
      notificationPolicyId: 'pol_all_nodes',
      createdAt: t0,
      updatedAt: t0,
    });

    // Batch 1: n_a fails, n_b is healthy bystander included in all_nodes summary
    await db.insert(checkBatches).values({
      id: 'b_all_1',
      planId: 'plan_all',
      triggerType: 'scheduled',
      mutateHysteresis: 1,
      sendNotifications: 1,
      scheduledForUtc: t0,
      status: 'completed',
      currentStage: 'done',
      ruleVersion: 'v1.0',
      snapshotJson: JSON.stringify({ notificationPolicyId: 'pol_all_nodes' }),
      deadlineAt: t0 + 300_000,
      startedAt: t0,
      finishedAt: t0 + 1_000,
    });
    await db.insert(nodeBatchSummaries).values([
      {
        id: 'nbs_all_1a',
        batchId: 'b_all_1',
        planId: 'plan_all',
        nodeId: 'n_a',
        status: 'endpoint_unreachable',
        ruleVersion: 'v1.0',
        createdAt: t0 + 1_000,
      },
      {
        id: 'nbs_all_1b',
        batchId: 'b_all_1',
        planId: 'plan_all',
        nodeId: 'n_b',
        status: 'healthy',
        ruleVersion: 'v1.0',
        createdAt: t0 + 1_000,
      },
    ]);

    let sendCount = 0;
    const mockFetch: typeof fetch = async () => {
      sendCount += 1;
      return new Response('ok', { status: 200 });
    };

    await handleNotifyMessage(
      env,
      { type: 'queue_notify', batchId: 'b_all_1', planId: 'plan_all', notificationPolicyId: 'pol_all_nodes' },
      { nowMs: t0 + 2_000, fetchImpl: mockFetch },
    );
    expect(sendCount).toBe(1);

    // Batch 2 (10 min later): n_a still failing, n_b fails for the FIRST TIME -> MUST NOT be suppressed!
    const t2 = t0 + 10 * 60_000;
    await db.insert(checkBatches).values({
      id: 'b_all_2',
      planId: 'plan_all',
      triggerType: 'scheduled',
      mutateHysteresis: 1,
      sendNotifications: 1,
      scheduledForUtc: t2,
      status: 'completed',
      currentStage: 'done',
      ruleVersion: 'v1.0',
      snapshotJson: JSON.stringify({ notificationPolicyId: 'pol_all_nodes' }),
      deadlineAt: t2 + 300_000,
      startedAt: t2,
      finishedAt: t2 + 1_000,
    });
    await db.insert(nodeBatchSummaries).values([
      {
        id: 'nbs_all_2a',
        batchId: 'b_all_2',
        planId: 'plan_all',
        nodeId: 'n_a',
        status: 'endpoint_unreachable',
        ruleVersion: 'v1.0',
        createdAt: t2 + 1_000,
      },
      {
        id: 'nbs_all_2b',
        batchId: 'b_all_2',
        planId: 'plan_all',
        nodeId: 'n_b',
        status: 'endpoint_unreachable',
        ruleVersion: 'v1.0',
        createdAt: t2 + 1_000,
      },
    ]);

    await handleNotifyMessage(
      env,
      { type: 'queue_notify', batchId: 'b_all_2', planId: 'plan_all', notificationPolicyId: 'pol_all_nodes' },
      { nowMs: t2 + 2_000, fetchImpl: mockFetch },
    );
    expect(sendCount).toBe(2);
  });
});

describe('notifications hardening edge cases', () => {
  it('stops Telegram chunk loop on first failure, rejects malformed botToken, preserves $& in templates, and blocks SSRF redirects on Feishu/WeCom', async () => {
    // 1) Telegram stops on chunk 2 failure (does not attempt chunk 3)
    const threeChunkText = Array.from({ length: 300 }, (_, i) => `Line-${i}: 端点连接失败（连续2轮测试超长拆片）`).join('\n');
    let tgCalls = 0;
    const stopRes = await sendNotificationToChannel(
      {
        id: 'ch_tg_stop',
        channelType: 'telegram',
        config: { botToken: '12345:valid_token_abc', chatId: '100' },
      },
      { title: 'Title', content: threeChunkText },
      {
        fetchImpl: async () => {
          tgCalls += 1;
          if (tgCalls === 2) {
            return Response.json({ ok: false, description: 'Too Many Requests' }, { status: 429 });
          }
          return Response.json({ ok: true, result: { message_id: tgCalls } });
        },
      },
    );
    expect(stopRes.ok).toBe(false);
    expect(stopRes.chunksSent).toBe(1);
    expect(tgCalls).toBe(2);

    // 2) Reject botToken with path/URL injection characters
    const badTokenRes = await sendNotificationToChannel(
      {
        id: 'ch_tg_bad',
        channelType: 'telegram',
        config: { botToken: '12345@169.254.169.254/evil', chatId: '100' },
      },
      { title: 'T', content: 'C' },
      {
        fetchImpl: async () => {
          throw new Error('fetch should not be called');
        },
      },
    );
    expect(badTokenRes.ok).toBe(false);
    expect(badTokenRes.errorCode).toBe('INVALID_CONFIG');

    // 3) renderRestrictedTemplate preserves literal $& / $$ without regex replacement distortion
    const special = renderRestrictedTemplate('{"msg":"{{content}}"}', { content: 'cost $& $$100' }, { jsonEscape: true });
    expect(JSON.parse(special)).toEqual({ msg: 'cost $& $$100' });

    // 4) Feishu & WeCom block SSRF redirects to cloud metadata IP
    for (const channelType of ['feishu', 'wecom'] as const) {
      const redirRes = await sendNotificationToChannel(
        {
          id: `ch_${channelType}_redir`,
          channelType,
          config: { webhookUrl: 'https://hooks.example.com/bot-hook' },
        },
        { title: 'T', content: 'C' },
        {
          fetchImpl: async () =>
            new Response(null, {
              status: 302,
              headers: { location: 'http://169.254.169.254/latest/meta-data/' },
            }),
        },
      );
      expect(redirRes.ok).toBe(false);
      expect(redirRes.errorCode).toBe('SSRF_BLOCKED');
    }

    // 5) Resend & Brevo scrub apiKey on error responses
    const resendSecret = 're_live_secret_must_scrub_789';
    const resendFail = await sendNotificationToChannel(
      {
        id: 'ch_resend_fail',
        channelType: 'email_resend',
        config: { apiKey: resendSecret, from: 'a@example.com', to: 'b@example.com' },
      },
      { title: 'T', content: 'C' },
      {
        fetchImpl: async () => new Response(`Unauthorized key ${resendSecret}`, { status: 401 }),
      },
    );
    expect(resendFail.ok).toBe(false);
    expect(resendFail.errorMessage).not.toContain(resendSecret);

    const brevoSecret = 'xkeysib_secret_must_scrub_456';
    const brevoFail = await sendNotificationToChannel(
      {
        id: 'ch_brevo_fail',
        channelType: 'email_brevo',
        config: { apiKey: brevoSecret, from: 'a@example.com', to: 'b@example.com' },
      },
      { title: 'T', content: 'C' },
      {
        fetchImpl: async () => new Response(`Invalid api-key ${brevoSecret}`, { status: 401 }),
      },
    );
    expect(brevoFail.ok).toBe(false);
    expect(brevoFail.errorMessage).not.toContain(brevoSecret);
  });
});

describe('Fix Round 1 regressions (Critical #1-#2 & Important #1-#5)', () => {
  beforeEach(async () => {
    await resetDb();
  });

  it('Critical #1: fetches strictly top-1 prior node_batch_summaries row per node in SQL without scanning full 90-day history into Worker JS', async () => {
    const db = createDb(env.DB);
    const t0 = Date.parse('2026-12-07T04:00:00Z');

    await db.insert(nodes).values([
      {
        id: 'n_hist_1',
        name: 'Hist-1',
        host: 'h1.example.com',
        port: 443,
        endpointKey: 'h1.example.com:443',
        identityKey: 'id_h1',
        transportFamily: 'tcp',
        probeCapability: 'tcp_supported',
        sourceType: 'manual',
        createdAt: t0,
        updatedAt: t0,
      },
      {
        id: 'n_hist_2',
        name: 'Hist-2',
        host: 'h2.example.com',
        port: 443,
        endpointKey: 'h2.example.com:443',
        identityKey: 'id_h2',
        transportFamily: 'tcp',
        probeCapability: 'tcp_supported',
        sourceType: 'manual',
        createdAt: t0,
        updatedAt: t0,
      },
    ]);

    await db.insert(notificationChannels).values({
      id: 'ch_hist',
      name: 'Hist Hook',
      channelType: 'webhook',
      enabled: 1,
      configEncrypted: await encryptSecret(
        env.APP_MASTER_KEY,
        JSON.stringify({ url: 'https://hooks.example.com/hist' }),
        'notification_channels:ch_hist:config',
      ),
      createdAt: t0,
      updatedAt: t0,
    });

    await db.insert(notificationPolicies).values({
      id: 'pol_hist',
      name: 'Hist Policy',
      channelIdsJson: JSON.stringify(['ch_hist']),
      contentMode: 'abnormal_only',
      aggregationMode: 'per_node',
      triggerMode: 'incident_and_recovery',
      cooldownMin: 60,
      repeatIntervalHr: 0,
      systemAlertsEnabled: 1,
      createdAt: t0,
      updatedAt: t0,
    });

    await db.insert(checkPlans).values({
      id: 'plan_hist',
      name: 'Hist Plan',
      enabled: 1,
      targetSelectorJson: '{"all":true}',
      cronExpr: '*/15 * * * *',
      timezone: 'Asia/Shanghai',
      stagesConfigJson: '{"primary":[],"review":[]}',
      pollingConfigJson: '{}',
      thresholdsJson: '{}',
      notificationPolicyId: 'pol_hist',
      createdAt: t0,
      updatedAt: t0,
    });

    // Seed 60 historical batches (120 summary rows across 2 nodes)
    for (let i = 0; i < 60; i += 1) {
      const ts = t0 - (60 - i) * 60_000;
      const batchId = `b_hist_${i}`;
      await db.insert(checkBatches).values({
        id: batchId,
        planId: 'plan_hist',
        triggerType: 'scheduled',
        mutateHysteresis: 1,
        sendNotifications: 1,
        scheduledForUtc: ts,
        status: 'completed',
        currentStage: 'done',
        ruleVersion: 'v1.0',
        snapshotJson: '{}',
        deadlineAt: ts + 60_000,
        startedAt: ts,
        finishedAt: ts + 1_000,
      });
      await db.insert(nodeBatchSummaries).values([
        {
          id: `nbs_h1_${i}`,
          batchId,
          planId: 'plan_hist',
          nodeId: 'n_hist_1',
          // Most recent prior batch (i=59) is healthy; older ones were endpoint_unreachable
          status: i === 59 ? 'healthy' : 'endpoint_unreachable',
          ruleVersion: 'v1.0',
          createdAt: ts + 1_000,
        },
        {
          id: `nbs_h2_${i}`,
          batchId,
          planId: 'plan_hist',
          nodeId: 'n_hist_2',
          // Most recent prior batch (i=59) is endpoint_unreachable
          status: i === 59 ? 'endpoint_unreachable' : 'healthy',
          ruleVersion: 'v1.0',
          createdAt: ts + 1_000,
        },
      ]);
    }

    // Current batch: n_hist_1 transitions healthy -> endpoint_unreachable (NEW incident),
    // n_hist_2 stays endpoint_unreachable -> endpoint_unreachable (NO alert under incident_and_recovery)
    await db.insert(checkBatches).values({
      id: 'b_hist_curr',
      planId: 'plan_hist',
      triggerType: 'scheduled',
      mutateHysteresis: 1,
      sendNotifications: 1,
      scheduledForUtc: t0,
      status: 'completed',
      currentStage: 'done',
      ruleVersion: 'v1.0',
      snapshotJson: JSON.stringify({ notificationPolicyId: 'pol_hist' }),
      deadlineAt: t0 + 60_000,
      startedAt: t0,
      finishedAt: t0 + 1_000,
    });
    await db.insert(nodeBatchSummaries).values([
      {
        id: 'nbs_h1_curr',
        batchId: 'b_hist_curr',
        planId: 'plan_hist',
        nodeId: 'n_hist_1',
        status: 'endpoint_unreachable',
        ruleVersion: 'v1.0',
        createdAt: t0 + 1_000,
      },
      {
        id: 'nbs_h2_curr',
        batchId: 'b_hist_curr',
        planId: 'plan_hist',
        nodeId: 'n_hist_2',
        status: 'endpoint_unreachable',
        ruleVersion: 'v1.0',
        createdAt: t0 + 1_000,
      },
    ]);

    // Spy on D1 prepare().bind().all() for prior-summary query to verify strictly <= 2 rows returned (1 per node)
    const priorQueryRowCounts: number[] = [];
    const wrappedDb = new Proxy(env.DB, {
      get(target, prop, receiver) {
        if (prop === 'prepare') {
          return (query: string) => {
            const stmt = target.prepare(query);
            if (query.includes('WITH target_nodes')) {
              return new Proxy(stmt, {
                get(sTarget, sProp, sReceiver) {
                  if (sProp === 'bind') {
                    return (...args: unknown[]) => {
                      const bound = sTarget.bind(...args);
                      return new Proxy(bound, {
                        get(bTarget, bProp, bReceiver) {
                          if (bProp === 'all') {
                            return async () => {
                              const res = await bTarget.all();
                              priorQueryRowCounts.push(res.results?.length ?? 0);
                              return res;
                            };
                          }
                          const v = Reflect.get(bTarget, bProp, bReceiver);
                          return typeof v === 'function' ? v.bind(bTarget) : v;
                        },
                      });
                    };
                  }
                  const v = Reflect.get(sTarget, sProp, sReceiver);
                  return typeof v === 'function' ? v.bind(sTarget) : v;
                },
              });
            }
            return stmt;
          };
        }
        const val = Reflect.get(target, prop, receiver);
        return typeof val === 'function' ? val.bind(target) : val;
      },
    });
    const spyEnv: Cloudflare.Env = { ...env, DB: wrappedDb };

    const sentPayloads: Array<Record<string, unknown>> = [];
    await handleNotifyMessage(
      spyEnv,
      { type: 'queue_notify', batchId: 'b_hist_curr', planId: 'plan_hist', notificationPolicyId: 'pol_hist' },
      {
        nowMs: t0 + 2_000,
        fetchImpl: async (_input, init) => {
          sentPayloads.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
          return new Response('ok', { status: 200 });
        },
      },
    );

    // Must have executed top-1 CTE query and returned strictly 2 rows (1 per node, NOT 120!)
    expect(priorQueryRowCounts).toEqual([2]);
    // Only n_hist_1 had a real healthy -> endpoint_unreachable transition
    expect(sentPayloads).toHaveLength(1);
    expect(sentPayloads[0]?.nodeId).toBe('n_hist_1');
  });

  it('Critical #2: catches Headers.set TypeError for non-Latin-1 CJK header values & invalid header names without aborting sibling channel delivery or losing logs', async () => {
    const db = createDb(env.DB);
    const t0 = Date.parse('2026-12-07T04:00:00Z');

    // Direct unit checks: CJK header value ({{title}}) & invalid header name return INVALID_CONFIG instead of throwing
    const cjkHeaderRes = await sendNotificationToChannel(
      {
        id: 'ch_cjk_hdr',
        channelType: 'webhook',
        config: {
          url: 'https://hooks.example.com/cjk',
          headers: { 'X-Alert-Title': '{{title}}' },
        },
      },
      { title: 'NodeCheck 节点告警', content: '端点连接失败' },
      {
        fetchImpl: async () => {
          throw new Error('fetch should not be called');
        },
      },
    );
    expect(cjkHeaderRes.ok).toBe(false);
    expect(cjkHeaderRes.errorCode).toBe('INVALID_CONFIG');

    const badNameRes = await sendNotificationToChannel(
      {
        id: 'ch_bad_name',
        channelType: 'webhook',
        config: {
          url: 'https://hooks.example.com/bad',
          headers: { 'Bad Header\x00Name': 'val' },
        },
      },
      { title: 'Alert', content: 'Down' },
      {
        fetchImpl: async () => {
          throw new Error('fetch should not be called');
        },
      },
    );
    expect(badNameRes.ok).toBe(false);
    expect(badNameRes.errorCode).toBe('INVALID_CONFIG');

    // End-to-end handleNotifyMessage with 1 healthy sibling + 1 CJK-header webhook
    await db.insert(nodes).values({
      id: 'n_c2',
      name: '香港节点-01',
      host: 'hk.example.com',
      port: 443,
      endpointKey: 'hk.example.com:443',
      identityKey: 'id_c2',
      transportFamily: 'tcp',
      probeCapability: 'tcp_supported',
      sourceType: 'manual',
      createdAt: t0,
      updatedAt: t0,
    });

    await db.insert(notificationChannels).values([
      {
        id: 'ch_c2_ok',
        name: 'Good Sibling',
        channelType: 'webhook',
        enabled: 1,
        configEncrypted: await encryptSecret(
          env.APP_MASTER_KEY,
          JSON.stringify({ url: 'https://hooks.example.com/sibling-ok' }),
          'notification_channels:ch_c2_ok:config',
        ),
        createdAt: t0,
        updatedAt: t0,
      },
      {
        id: 'ch_c2_bad_hdr',
        name: 'CJK Header Webhook',
        channelType: 'webhook',
        enabled: 1,
        configEncrypted: await encryptSecret(
          env.APP_MASTER_KEY,
          JSON.stringify({
            url: 'https://hooks.example.com/sibling-cjk',
            headers: {
              'X-Alert-Title': '{{title}}',
              Authorization: 'Bearer super_secret_c2_token_xyz',
            },
          }),
          'notification_channels:ch_c2_bad_hdr:config',
        ),
        createdAt: t0,
        updatedAt: t0,
      },
    ]);

    await db.insert(notificationPolicies).values({
      id: 'pol_c2',
      name: 'C2 Policy',
      channelIdsJson: JSON.stringify(['ch_c2_ok', 'ch_c2_bad_hdr']),
      contentMode: 'abnormal_only',
      aggregationMode: 'per_node',
      triggerMode: 'incident_and_recovery',
      cooldownMin: 60,
      repeatIntervalHr: 0,
      systemAlertsEnabled: 1,
      createdAt: t0,
      updatedAt: t0,
    });

    await db.insert(checkBatches).values({
      id: 'b_c2',
      planId: null,
      triggerType: 'scheduled',
      mutateHysteresis: 1,
      sendNotifications: 1,
      scheduledForUtc: t0,
      status: 'completed',
      currentStage: 'done',
      ruleVersion: 'v1.0',
      snapshotJson: JSON.stringify({ notificationPolicyId: 'pol_c2' }),
      deadlineAt: t0 + 60_000,
      startedAt: t0,
      finishedAt: t0 + 1_000,
    });
    await db.insert(nodeBatchSummaries).values({
      id: 'nbs_c2',
      batchId: 'b_c2',
      planId: null,
      nodeId: 'n_c2',
      status: 'endpoint_unreachable',
      ruleVersion: 'v1.0',
      explanationText: '端点连接失败',
      createdAt: t0 + 1_000,
    });

    let okSiblingHits = 0;
    const mockFetch: typeof fetch = async (input) => {
      if (String(input).includes('sibling-ok')) {
        okSiblingHits += 1;
        return new Response('ok', { status: 200 });
      }
      throw new Error('bad header channel should not invoke fetch');
    };

    // Must resolve without throwing!
    await handleNotifyMessage(
      env,
      { type: 'queue_notify', batchId: 'b_c2', notificationPolicyId: 'pol_c2' },
      { nowMs: t0 + 2_000, fetchImpl: mockFetch },
    );
    expect(okSiblingHits).toBe(1);

    const logs = await db
      .select()
      .from(notificationLogs)
      .where(eq(notificationLogs.batchId, 'b_c2'))
      .all();
    expect(logs).toHaveLength(2);
    expect(logs.find((l) => l.channelId === 'ch_c2_ok')?.status).toBe('sent');
    const badLog = logs.find((l) => l.channelId === 'ch_c2_bad_hdr');
    expect(badLog?.status).toBe('failed');
    expect(badLog?.errorMessage).not.toContain('super_secret_c2_token_xyz');

    // Redelivery must NOT double-send the already-succeeded sibling channel
    await handleNotifyMessage(
      env,
      { type: 'queue_notify', batchId: 'b_c2', notificationPolicyId: 'pol_c2' },
      { nowMs: t0 + 5_000, fetchImpl: mockFetch },
    );
    expect(okSiblingHits).toBe(1);
  });

  it('Important #1: excludes diagnostic manual_node (mutate_hysteresis=0) batches from scheduled prevStatus and statusChanged', async () => {
    const db = createDb(env.DB);
    const t0 = Date.parse('2026-12-07T04:00:00Z');

    await db.insert(nodes).values({
      id: 'n_imp1',
      name: 'SG-01',
      host: 'sg1.example.com',
      port: 443,
      endpointKey: 'sg1.example.com:443',
      identityKey: 'id_imp1',
      transportFamily: 'tcp',
      probeCapability: 'tcp_supported',
      sourceType: 'manual',
      createdAt: t0,
      updatedAt: t0,
    });

    await db.insert(notificationChannels).values({
      id: 'ch_imp1',
      name: 'Imp1 Hook',
      channelType: 'webhook',
      enabled: 1,
      configEncrypted: await encryptSecret(
        env.APP_MASTER_KEY,
        JSON.stringify({ url: 'https://hooks.example.com/imp1' }),
        'notification_channels:ch_imp1:config',
      ),
      createdAt: t0,
      updatedAt: t0,
    });

    await db.insert(notificationPolicies).values({
      id: 'pol_imp1',
      name: 'Imp1 Policy',
      channelIdsJson: JSON.stringify(['ch_imp1']),
      contentMode: 'abnormal_only',
      aggregationMode: 'per_node',
      triggerMode: 'incident_and_recovery',
      cooldownMin: 60,
      repeatIntervalHr: 0,
      systemAlertsEnabled: 1,
      createdAt: t0,
      updatedAt: t0,
    });

    await db.insert(checkPlans).values({
      id: 'plan_imp1',
      name: 'Imp1 Plan',
      enabled: 1,
      targetSelectorJson: '{"all":true}',
      cronExpr: '*/15 * * * *',
      timezone: 'Asia/Shanghai',
      stagesConfigJson: '{"primary":[],"review":[]}',
      pollingConfigJson: '{}',
      thresholdsJson: '{}',
      notificationPolicyId: 'pol_imp1',
      createdAt: t0,
      updatedAt: t0,
    });

    // 1) Scheduled batch 1 (mutate_hysteresis=1): node is healthy
    await db.insert(checkBatches).values({
      id: 'b_sched_1',
      planId: 'plan_imp1',
      triggerType: 'scheduled',
      mutateHysteresis: 1,
      sendNotifications: 1,
      scheduledForUtc: t0,
      status: 'completed',
      currentStage: 'done',
      ruleVersion: 'v1.0',
      snapshotJson: JSON.stringify({ notificationPolicyId: 'pol_imp1' }),
      deadlineAt: t0 + 60_000,
      startedAt: t0,
      finishedAt: t0 + 1_000,
    });
    await db.insert(nodeBatchSummaries).values({
      id: 'nbs_sched_1',
      batchId: 'b_sched_1',
      planId: 'plan_imp1',
      nodeId: 'n_imp1',
      status: 'healthy',
      ruleVersion: 'v1.0',
      createdAt: t0 + 1_000,
    });

    // 2) Diagnostic manual_node batch (mutate_hysteresis=0, same planId!): transiently sees endpoint_unreachable
    await db.insert(checkBatches).values({
      id: 'b_diag_manual',
      planId: 'plan_imp1',
      triggerType: 'manual_node',
      mutateHysteresis: 0,
      sendNotifications: 0,
      scheduledForUtc: t0 + 60_000,
      status: 'completed',
      currentStage: 'done',
      ruleVersion: 'v1.0',
      snapshotJson: '{}',
      deadlineAt: t0 + 120_000,
      startedAt: t0 + 60_000,
      finishedAt: t0 + 61_000,
    });
    await db.insert(nodeBatchSummaries).values({
      id: 'nbs_diag_manual',
      batchId: 'b_diag_manual',
      planId: 'plan_imp1',
      nodeId: 'n_imp1',
      status: 'endpoint_unreachable',
      ruleVersion: 'v1.0',
      createdAt: t0 + 61_000,
    });

    // 3) Next scheduled batch 2 (mutate_hysteresis=1): confirms endpoint_unreachable!
    // Must compare against b_sched_1 ('healthy'), NOT b_diag_manual ('endpoint_unreachable'), so it alerts!
    await db.insert(checkBatches).values({
      id: 'b_sched_2',
      planId: 'plan_imp1',
      triggerType: 'scheduled',
      mutateHysteresis: 1,
      sendNotifications: 1,
      scheduledForUtc: t0 + 120_000,
      status: 'completed',
      currentStage: 'done',
      ruleVersion: 'v1.0',
      snapshotJson: JSON.stringify({ notificationPolicyId: 'pol_imp1' }),
      deadlineAt: t0 + 180_000,
      startedAt: t0 + 120_000,
      finishedAt: t0 + 121_000,
    });
    await db.insert(nodeBatchSummaries).values({
      id: 'nbs_sched_2',
      batchId: 'b_sched_2',
      planId: 'plan_imp1',
      nodeId: 'n_imp1',
      status: 'endpoint_unreachable',
      ruleVersion: 'v1.0',
      createdAt: t0 + 121_000,
    });

    const delivered: Array<Record<string, unknown>> = [];
    await handleNotifyMessage(
      env,
      { type: 'queue_notify', batchId: 'b_sched_2', planId: 'plan_imp1', notificationPolicyId: 'pol_imp1' },
      {
        nowMs: t0 + 122_000,
        fetchImpl: async (_input, init) => {
          delivered.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
          return new Response('ok', { status: 200 });
        },
      },
    );

    expect(delivered).toHaveLength(1);
    expect(delivered[0]?.prevStatus).toBe('healthy');
    expect(delivered[0]?.status).toBe('endpoint_unreachable');
  });

  it('Important #2: all_nodes + batch_summary logs only triggered candidates (never emits sent for cooldown-suppressed or non-triggered abnormal nodes)', async () => {
    const db = createDb(env.DB);
    const t0 = Date.parse('2026-12-07T04:00:00Z');

    await db.insert(nodes).values([
      {
        id: 'n_i2_a',
        name: 'Node-A',
        host: 'a.example.com',
        port: 443,
        endpointKey: 'a.example.com:443',
        identityKey: 'id_i2_a',
        transportFamily: 'tcp',
        probeCapability: 'tcp_supported',
        sourceType: 'manual',
        createdAt: t0,
        updatedAt: t0,
      },
      {
        id: 'n_i2_b',
        name: 'Node-B',
        host: 'b.example.com',
        port: 443,
        endpointKey: 'b.example.com:443',
        identityKey: 'id_i2_b',
        transportFamily: 'tcp',
        probeCapability: 'tcp_supported',
        sourceType: 'manual',
        createdAt: t0,
        updatedAt: t0,
      },
    ]);

    await db.insert(notificationChannels).values({
      id: 'ch_i2',
      name: 'I2 Hook',
      channelType: 'webhook',
      enabled: 1,
      configEncrypted: await encryptSecret(
        env.APP_MASTER_KEY,
        JSON.stringify({ url: 'https://hooks.example.com/i2' }),
        'notification_channels:ch_i2:config',
      ),
      createdAt: t0,
      updatedAt: t0,
    });

    await db.insert(notificationPolicies).values({
      id: 'pol_i2',
      name: 'I2 Policy',
      channelIdsJson: JSON.stringify(['ch_i2']),
      contentMode: 'all_nodes',
      aggregationMode: 'batch_summary',
      triggerMode: 'incident_and_recovery',
      cooldownMin: 60,
      repeatIntervalHr: 4,
      systemAlertsEnabled: 1,
      createdAt: t0,
      updatedAt: t0,
    });

    await db.insert(checkPlans).values({
      id: 'plan_i2',
      name: 'I2 Plan',
      enabled: 1,
      targetSelectorJson: '{"all":true}',
      cronExpr: '*/15 * * * *',
      timezone: 'Asia/Shanghai',
      stagesConfigJson: '{"primary":[],"review":[]}',
      pollingConfigJson: '{}',
      thresholdsJson: '{}',
      notificationPolicyId: 'pol_i2',
      createdAt: t0,
      updatedAt: t0,
    });

    // Subcase A: n_i2_a flapped (healthy -> endpoint_unreachable) within 60m cooldown of a prior fault alert,
    // while n_i2_b newly fails -> n_i2_a MUST only have suppressed_cooldown (NO sent row!), n_i2_b gets sent!
    await db.insert(checkBatches).values({
      id: 'b_i2_prev',
      planId: 'plan_i2',
      triggerType: 'scheduled',
      mutateHysteresis: 1,
      sendNotifications: 1,
      scheduledForUtc: t0 - 15 * 60_000,
      status: 'completed',
      currentStage: 'done',
      ruleVersion: 'v1.0',
      snapshotJson: '{}',
      deadlineAt: t0,
      startedAt: t0 - 15 * 60_000,
      finishedAt: t0 - 14 * 60_000,
    });
    await db.insert(nodeBatchSummaries).values([
      {
        id: 'nbs_i2_prev_a',
        batchId: 'b_i2_prev',
        planId: 'plan_i2',
        nodeId: 'n_i2_a',
        status: 'healthy',
        ruleVersion: 'v1.0',
        createdAt: t0 - 14 * 60_000,
      },
      {
        id: 'nbs_i2_prev_b',
        batchId: 'b_i2_prev',
        planId: 'plan_i2',
        nodeId: 'n_i2_b',
        status: 'healthy',
        ruleVersion: 'v1.0',
        createdAt: t0 - 14 * 60_000,
      },
    ]);
    // Prior fault log for n_i2_a 20 min ago -> puts n_i2_a inside 60min cooldown
    await db.insert(notificationLogs).values({
      id: 'nlog_i2_prior_a',
      batchId: 'b_i2_older',
      planId: 'plan_i2',
      nodeId: 'n_i2_a',
      channelId: 'ch_i2',
      alertType: 'node_result',
      status: 'sent',
      attempts: 1,
      errorMessage: null,
      sentAt: t0 - 20 * 60_000,
    });

    await db.insert(checkBatches).values({
      id: 'b_i2_curr',
      planId: 'plan_i2',
      triggerType: 'scheduled',
      mutateHysteresis: 1,
      sendNotifications: 1,
      scheduledForUtc: t0,
      status: 'completed',
      currentStage: 'done',
      ruleVersion: 'v1.0',
      snapshotJson: JSON.stringify({ notificationPolicyId: 'pol_i2' }),
      deadlineAt: t0 + 60_000,
      startedAt: t0,
      finishedAt: t0 + 1_000,
    });
    await db.insert(nodeBatchSummaries).values([
      {
        id: 'nbs_i2_curr_a',
        batchId: 'b_i2_curr',
        planId: 'plan_i2',
        nodeId: 'n_i2_a',
        status: 'endpoint_unreachable',
        ruleVersion: 'v1.0',
        createdAt: t0 + 1_000,
      },
      {
        id: 'nbs_i2_curr_b',
        batchId: 'b_i2_curr',
        planId: 'plan_i2',
        nodeId: 'n_i2_b',
        status: 'endpoint_unreachable',
        ruleVersion: 'v1.0',
        createdAt: t0 + 1_000,
      },
    ]);

    const okFetch: typeof fetch = async () => new Response('ok', { status: 200 });
    await handleNotifyMessage(
      env,
      { type: 'queue_notify', batchId: 'b_i2_curr', planId: 'plan_i2', notificationPolicyId: 'pol_i2' },
      { nowMs: t0 + 2_000, fetchImpl: okFetch },
    );

    const logsA = await db
      .select()
      .from(notificationLogs)
      .where(eq(notificationLogs.batchId, 'b_i2_curr'))
      .all();
    expect(logsA.filter((l) => l.nodeId === 'n_i2_a').map((l) => l.status)).toEqual([
      'suppressed_cooldown',
    ]);
    expect(logsA.filter((l) => l.nodeId === 'n_i2_b').map((l) => l.status)).toEqual(['sent']);

    // Subcase B (2 hours later): n_i2_a is STILL ongoing abnormal (not due for 4h repeat yet),
    // while n_i2_b RECOVERS -> summary sends for n_i2_b recovery, n_i2_a must NOT get a 'sent' row!
    const t2h = t0 + 2 * 3_600_000;
    await db.insert(checkBatches).values({
      id: 'b_i2_rec',
      planId: 'plan_i2',
      triggerType: 'scheduled',
      mutateHysteresis: 1,
      sendNotifications: 1,
      scheduledForUtc: t2h,
      status: 'completed',
      currentStage: 'done',
      ruleVersion: 'v1.0',
      snapshotJson: JSON.stringify({ notificationPolicyId: 'pol_i2' }),
      deadlineAt: t2h + 60_000,
      startedAt: t2h,
      finishedAt: t2h + 1_000,
    });
    await db.insert(nodeBatchSummaries).values([
      {
        id: 'nbs_i2_rec_a',
        batchId: 'b_i2_rec',
        planId: 'plan_i2',
        nodeId: 'n_i2_a',
        status: 'endpoint_unreachable',
        ruleVersion: 'v1.0',
        createdAt: t2h + 1_000,
      },
      {
        id: 'nbs_i2_rec_b',
        batchId: 'b_i2_rec',
        planId: 'plan_i2',
        nodeId: 'n_i2_b',
        status: 'healthy',
        ruleVersion: 'v1.0',
        createdAt: t2h + 1_000,
      },
    ]);

    await handleNotifyMessage(
      env,
      { type: 'queue_notify', batchId: 'b_i2_rec', planId: 'plan_i2', notificationPolicyId: 'pol_i2' },
      { nowMs: t2h + 2_000, fetchImpl: okFetch },
    );

    const logsRec = await db
      .select()
      .from(notificationLogs)
      .where(eq(notificationLogs.batchId, 'b_i2_rec'))
      .all();
    expect(logsRec).toHaveLength(1);
    expect(logsRec[0]).toMatchObject({
      nodeId: 'n_i2_b',
      alertType: 'recovery',
      status: 'sent',
    });
  });

  it('Important #3: synchronously pre-reserves multi-chunk Telegram subrequests <= 30 across 4 concurrent workers and estimates queue_notify subrequests for consumer pre-deferral', async () => {
    const db = createDb(env.DB);
    const t0 = Date.parse('2026-12-07T04:00:00Z');

    // Verify estimateChannelMessageSubrequests for multi-chunk Telegram & email_cf
    const longExpl = Array.from({ length: 460 }, (_, i) => `Detail-${i}: 端点连接失败（超长诊断信息用于测试多片预算预留）`).join('\n');
    const expectedChunksPerNode = estimateChannelMessageSubrequests('telegram', {
      title: 'NodeCheck 节点告警：TG-Node-0 (端点连接失败)',
      content: `- TG-Node-0 (tg0.example.com:443): 端点连接失败 | ${longExpl}`,
    });
    expect(expectedChunksPerNode).toBeGreaterThanOrEqual(4);
    expect(estimateChannelMessageSubrequests('email_cf', { title: 'T', content: longExpl })).toBe(0);

    // Seed 10 nodes with long explanations so each per_node Telegram dispatch takes >= 4 chunks (>= 40 subrequests total)
    const nodeRows = Array.from({ length: 10 }, (_, i) => ({
      id: `n_tg_${i}`,
      name: `TG-Node-${i}`,
      host: `tg${i}.example.com`,
      port: 443,
      endpointKey: `tg${i}.example.com:443`,
      identityKey: `id_tg_${i}`,
      transportFamily: 'tcp' as const,
      probeCapability: 'tcp_supported' as const,
      sourceType: 'manual' as const,
      createdAt: t0,
      updatedAt: t0,
    }));
    for (let i = 0; i < nodeRows.length; i += 5) {
      await db.insert(nodes).values(nodeRows.slice(i, i + 5));
    }

    await db.insert(notificationChannels).values({
      id: 'ch_tg_budget',
      name: 'Budget Telegram',
      channelType: 'telegram',
      enabled: 1,
      configEncrypted: await encryptSecret(
        env.APP_MASTER_KEY,
        JSON.stringify({ botToken: '111222:AA_BUDGET_TEST_TOKEN', chatId: '-100111' }),
        'notification_channels:ch_tg_budget:config',
      ),
      createdAt: t0,
      updatedAt: t0,
    });

    await db.insert(notificationPolicies).values({
      id: 'pol_tg_budget',
      name: 'TG Budget Policy',
      channelIdsJson: JSON.stringify(['ch_tg_budget']),
      contentMode: 'abnormal_only',
      aggregationMode: 'per_node',
      triggerMode: 'every_run',
      cooldownMin: 60,
      repeatIntervalHr: 0,
      systemAlertsEnabled: 1,
      createdAt: t0,
      updatedAt: t0,
    });

    await db.insert(checkBatches).values({
      id: 'b_tg_budget',
      planId: null,
      triggerType: 'scheduled',
      mutateHysteresis: 1,
      sendNotifications: 1,
      scheduledForUtc: t0,
      status: 'completed',
      currentStage: 'done',
      ruleVersion: 'v1.0',
      snapshotJson: JSON.stringify({ notificationPolicyId: 'pol_tg_budget' }),
      deadlineAt: t0 + 300_000,
      startedAt: t0,
      finishedAt: t0 + 1_000,
    });

    for (let i = 0; i < 10; i += 1) {
      await db.insert(nodeBatchSummaries).values({
        id: `nbs_tg_${i}`,
        batchId: 'b_tg_budget',
        planId: null,
        nodeId: `n_tg_${i}`,
        status: 'endpoint_unreachable',
        ruleVersion: 'v1.0',
        explanationText: longExpl,
        createdAt: t0 + 1_000,
      });
    }

    // 1) Check estimateQueueMessageSubrequests returns 10 (not hardcoded 1!)
    const notifyPayload: QueueNotifyPayload = {
      type: 'queue_notify',
      batchId: 'b_tg_budget',
      notificationPolicyId: 'pol_tg_budget',
    };
    const est = await estimateQueueMessageSubrequests(db, notifyPayload, t0 + 2_000);
    expect(est).toBe(10);

    // 2) Run handleNotifyMessage with 4 concurrent workers -> total fetch calls in first run MUST NOT exceed 30!
    let run1FetchCalls = 0;
    const delayedOkFetch: typeof fetch = async () => {
      run1FetchCalls += 1;
      await new Promise((r) => setTimeout(r, 2));
      return Response.json({ ok: true, result: { message_id: run1FetchCalls } });
    };

    await expect(
      handleNotifyMessage(env, notifyPayload, { nowMs: t0 + 2_000, fetchImpl: delayedOkFetch }),
    ).rejects.toThrow(/Too many subrequests/i);

    expect(run1FetchCalls).toBeGreaterThan(0);
    expect(run1FetchCalls).toBeLessThanOrEqual(30);

    const logsAfterRun1 = await db
      .select()
      .from(notificationLogs)
      .where(eq(notificationLogs.batchId, 'b_tg_budget'))
      .all();
    expect(logsAfterRun1.length).toBeGreaterThan(0);
    expect(logsAfterRun1.length).toBeLessThan(10);
    expect(logsAfterRun1.every((l) => l.status === 'sent')).toBe(true);

    // 3) Retry completes the remaining nodes cleanly with zero duplicates!
    let run2FetchCalls = 0;
    await handleNotifyMessage(env, notifyPayload, {
      nowMs: t0 + 12_000,
      fetchImpl: async () => {
        run2FetchCalls += 1;
        return Response.json({ ok: true, result: { message_id: run2FetchCalls } });
      },
    });
    expect(run2FetchCalls).toBeGreaterThan(0);
    expect(run2FetchCalls).toBeLessThanOrEqual(30);

    const logsAfterRun2 = await db
      .select()
      .from(notificationLogs)
      .where(eq(notificationLogs.batchId, 'b_tg_budget'))
      .all();
    expect(logsAfterRun2).toHaveLength(10);
    expect(new Set(logsAfterRun2.map((l) => l.nodeId)).size).toBe(10);
    // Once all sent, estimateQueueMessageSubrequests drops to 0
    expect(await estimateQueueMessageSubrequests(db, notifyPayload, t0 + 15_000)).toBe(0);

    // 4) Verify handleCheckQueueBatch pre-defers queue_notify after a 25-subrequest queue_submit_chunk
    await db.insert(providerAccounts).values({
      id: 'prov_est',
      providerType: 'globalping',
      name: 'GP',
      enabled: 1,
      priority: 100,
      configJson: '{}',
      capabilitiesJson: '{}',
      createdAt: t0,
      updatedAt: t0,
    });
    await db.insert(checkBatches).values({
      id: 'b_sub_heavy',
      planId: null,
      triggerType: 'scheduled',
      mutateHysteresis: 0,
      sendNotifications: 0,
      scheduledForUtc: t0 + 1,
      status: 'running',
      currentStage: 'primary',
      ruleVersion: 'v1.0',
      snapshotJson: '{}',
      deadlineAt: t0 + 300_000,
      startedAt: t0,
    });
    const heavyTaskIds: string[] = [];
    for (let i = 0; i < 25; i += 1) {
      const tid = `t_heavy_${i}`;
      heavyTaskIds.push(tid);
      await db.insert(checkTasks).values({
        id: tid,
        batchId: 'b_sub_heavy',
        providerAccountId: 'prov_est',
        targetKey: `h${i}.example.com:443`,
        checkType: 'tcping',
        phase: 'primary',
        targetHost: `h${i}.example.com`,
        targetPort: 443,
        probeSelectionJson: '{"groups":["overseas"]}',
        idempotencyKey: `idem_heavy_${i}`,
        stage: 'pending_submit',
        deadlineAt: t0 + 300_000,
        updatedAt: t0,
      });
    }

    // Create a fresh unsent notify batch with 10 nodes -> est = 10; 25 + 10 = 35 > 30 -> MUST pre-defer!
    await db.insert(checkBatches).values({
      id: 'b_notify_defer',
      planId: null,
      triggerType: 'scheduled',
      mutateHysteresis: 1,
      sendNotifications: 1,
      scheduledForUtc: t0 + 2,
      status: 'completed',
      currentStage: 'done',
      ruleVersion: 'v1.0',
      snapshotJson: JSON.stringify({ notificationPolicyId: 'pol_tg_budget' }),
      deadlineAt: t0 + 300_000,
      startedAt: t0,
      finishedAt: t0 + 1_000,
    });
    for (let i = 0; i < 10; i += 1) {
      await db.insert(nodeBatchSummaries).values({
        id: `nbs_def_${i}`,
        batchId: 'b_notify_defer',
        planId: null,
        nodeId: `n_tg_${i}`,
        status: 'endpoint_unreachable',
        ruleVersion: 'v1.0',
        createdAt: t0 + 1_000,
      });
    }

    const msgStates = [
      { id: 'm1', acked: false, retried: false, delaySeconds: undefined as number | undefined },
      { id: 'm2', acked: false, retried: false, delaySeconds: undefined as number | undefined },
    ];
    const messages = [
      {
        id: 'm1',
        timestamp: new Date(t0),
        attempts: 1,
        body: { type: 'queue_submit_chunk', batchId: 'b_sub_heavy', taskIds: heavyTaskIds } as QueuePayload,
        ack: () => {
          msgStates[0]!.acked = true;
        },
        retry: (o?: QueueRetryOptions) => {
          msgStates[0]!.retried = true;
          msgStates[0]!.delaySeconds = o?.delaySeconds;
        },
      },
      {
        id: 'm2',
        timestamp: new Date(t0),
        attempts: 1,
        body: {
          type: 'queue_notify',
          batchId: 'b_notify_defer',
          notificationPolicyId: 'pol_tg_budget',
        } as QueuePayload,
        ack: () => {
          msgStates[1]!.acked = true;
        },
        retry: (o?: QueueRetryOptions) => {
          msgStates[1]!.retried = true;
          msgStates[1]!.delaySeconds = o?.delaySeconds;
        },
      },
    ];
    const fakeBatch = {
      queue: 'nodecheck-check-queue',
      messages,
      ackAll: () => {},
      retryAll: () => {},
    } as unknown as MessageBatch<QueuePayload>;

    let notifySentInDeferredBatch = false;
    await handleCheckQueueBatch(fakeBatch, env, {
      nowMs: t0 + 2_000,
      adapterOverride: {
        submitCheck: async () => ({
          mode: 'sync' as const,
          observations: [
            {
              probeCode: 'ov1',
              probeGroup: 'overseas' as const,
              success: true,
              errorClass: 'none' as const,
            },
          ],
          costUnits: 1,
        }),
      },
      fetchImpl: async () => {
        notifySentInDeferredBatch = true;
        return Response.json({ ok: true });
      },
    });

    expect(msgStates[0]?.acked).toBe(true);
    expect(msgStates[1]?.retried).toBe(true);
    expect(msgStates[1]?.delaySeconds).toBe(10);
    expect(notifySentInDeferredBatch).toBe(false);
  });

  it('Important #4: rejects Telegram backslash/control-char botToken and query/fragment apiBaseUrl, supports custom path prefix, and scrubs apiBaseUrl secrets', async () => {
    // 1) Backslash traversal rejected
    const backslashRes = await sendNotificationToChannel(
      {
        id: 'ch_tg_bs',
        channelType: 'telegram',
        config: { botToken: '12345\\..\\getMe', chatId: '100' },
      },
      { title: 'T', content: 'C' },
      {
        fetchImpl: async () => {
          throw new Error('fetch should not be called');
        },
      },
    );
    expect(backslashRes.ok).toBe(false);
    expect(backslashRes.errorCode).toBe('INVALID_CONFIG');

    // 2) Control character rejected
    const ctrlRes = await sendNotificationToChannel(
      {
        id: 'ch_tg_ctrl',
        channelType: 'telegram',
        config: { botToken: '12345:abc\x00def', chatId: '100' },
      },
      { title: 'T', content: 'C' },
      {
        fetchImpl: async () => {
          throw new Error('fetch should not be called');
        },
      },
    );
    expect(ctrlRes.ok).toBe(false);
    expect(ctrlRes.errorCode).toBe('INVALID_CONFIG');

    // 3) apiBaseUrl with query or fragment rejected
    for (const badBase of ['https://tg-proxy.example.com/api?key=secret123', 'https://tg-proxy.example.com/api#frag']) {
      const baseRes = await sendNotificationToChannel(
        {
          id: 'ch_tg_q',
          channelType: 'telegram',
          config: { botToken: '12345:valid_token', chatId: '100', apiBaseUrl: badBase },
        },
        { title: 'T', content: 'C' },
        {
          fetchImpl: async () => {
            throw new Error('fetch should not be called');
          },
        },
      );
      expect(baseRes.ok).toBe(false);
      expect(baseRes.errorCode).toBe('INVALID_CONFIG');
    }

    // 4) Custom path prefix works cleanly AND path secret in apiBaseUrl is scrubbed on error
    const proxySecretSegment = 'my_super_secret_proxy_path_987654';
    let requestedUrl = '';
    const errRes = await sendNotificationToChannel(
      {
        id: 'ch_tg_proxy',
        channelType: 'telegram',
        config: {
          botToken: '12345:valid_token_99',
          chatId: '100',
          apiBaseUrl: `https://tg-proxy.example.com/${proxySecretSegment}/`,
        },
      },
      { title: 'T', content: 'C' },
      {
        fetchImpl: async (input) => {
          requestedUrl = String(input);
          throw new Error(`Proxy error on ${requestedUrl}`);
        },
      },
    );
    expect(requestedUrl).toBe(
      `https://tg-proxy.example.com/${proxySecretSegment}/bot12345:valid_token_99/sendMessage`,
    );
    expect(errRes.ok).toBe(false);
    expect(errRes.errorMessage).not.toContain(proxySecretSegment);
    expect(errRes.errorMessage).not.toContain('12345:valid_token_99');
  });

  it('Important #5: scrubs bare Authorization scheme tokens and overlapping secret prefixes in descending length order', async () => {
    // 1) Upstream error echoes only bare token (without "Bearer " prefix)
    const bareToken = 'tok_bare_secret_value_xyz_999';
    const bearerRes = await sendNotificationToChannel(
      {
        id: 'ch_hook_auth',
        channelType: 'webhook',
        config: {
          url: 'https://hooks.example.com/auth',
          headers: { Authorization: `Bearer ${bareToken}` },
        },
      },
      { title: 'T', content: 'C' },
      {
        fetchImpl: async () => new Response(`Invalid token: ${bareToken}`, { status: 401 }),
      },
    );
    expect(bearerRes.ok).toBe(false);
    expect(bearerRes.errorMessage).not.toContain(bareToken);

    // 2) Overlapping secret prefix: shorter secret in URL query is a prefix of longer secret in header
    const shortPrefix = 'prefix1234';
    const longSecret = `${shortPrefix}_tail_must_not_leak_999`;
    const overlapRes = await sendNotificationToChannel(
      {
        id: 'ch_hook_overlap',
        channelType: 'webhook',
        config: {
          url: `https://hooks.example.com/notify?key=${shortPrefix}`,
          headers: { 'X-Api-Key': longSecret },
        },
      },
      { title: 'T', content: 'C' },
      {
        fetchImpl: async () => new Response(`Rejected key: ${longSecret}`, { status: 403 }),
      },
    );
    expect(overlapRes.ok).toBe(false);
    expect(overlapRes.errorMessage).not.toContain(longSecret);
    expect(overlapRes.errorMessage).not.toContain('_tail_must_not_leak_999');
  });
});

describe('Fix Round 2 regressions (mixed email_cf + HTTP retry estimation & duplicate channel IDs)', () => {
  beforeEach(async () => {
    await resetDb();
  });

  it('Important: filters sentLogs strictly to enabled HTTP channels and deduplicates channelIds across D1 IN chunks when estimating per_node retry subrequests', async () => {
    const db = createDb(env.DB);
    const t0 = Date.parse('2026-12-07T04:00:00Z');
    const longExpl = Array.from(
      { length: 460 },
      (_, i) => `Detail-${i}: 端点连接失败（超长诊断信息用于测试混合 email_cf 与 HTTP 渠道重试预算估算）`,
    ).join('\n');

    // Seed 10 nodes (in chunks of 5 for D1 param limit)
    const nodeRows = Array.from({ length: 10 }, (_, i) => ({
      id: `n_r2_${i}`,
      name: `R2-Node-${i}`,
      host: `r2-${i}.example.com`,
      port: 443,
      endpointKey: `r2-${i}.example.com:443`,
      identityKey: `id_r2_${i}`,
      transportFamily: 'tcp' as const,
      probeCapability: 'tcp_supported' as const,
      sourceType: 'manual' as const,
      createdAt: t0,
      updatedAt: t0,
    }));
    for (let i = 0; i < nodeRows.length; i += 5) {
      await db.insert(nodes).values(nodeRows.slice(i, i + 5));
    }

    // Channels: 1 email_cf (0 HTTP subrequests), 1 multi-chunk telegram (HTTP), 1 disabled webhook
    await db.insert(notificationChannels).values([
      {
        id: 'ch_r2_email',
        name: 'CF Email',
        channelType: 'email_cf',
        enabled: 1,
        configEncrypted: await encryptSecret(
          env.APP_MASTER_KEY,
          JSON.stringify({ from: 'alerts@nodecheck.example', to: 'ops@nodecheck.example' }),
          'notification_channels:ch_r2_email:config',
        ),
        createdAt: t0,
        updatedAt: t0,
      },
      {
        id: 'ch_r2_tg',
        name: 'TG HTTP',
        channelType: 'telegram',
        enabled: 1,
        configEncrypted: await encryptSecret(
          env.APP_MASTER_KEY,
          JSON.stringify({ botToken: '222333:AA_R2_MIXED_TOKEN', chatId: '-100222' }),
          'notification_channels:ch_r2_tg:config',
        ),
        createdAt: t0,
        updatedAt: t0,
      },
      {
        id: 'ch_r2_disabled',
        name: 'Disabled Hook',
        channelType: 'webhook',
        enabled: 0,
        configEncrypted: await encryptSecret(
          env.APP_MASTER_KEY,
          JSON.stringify({ url: 'https://hooks.example.com/disabled' }),
          'notification_channels:ch_r2_disabled:config',
        ),
        createdAt: t0,
        updatedAt: t0,
      },
    ]);

    // Build > 50 channelIds with duplicate ch_r2_tg spanning chunk 0 and chunk 1 (index 1 and index 52)
    const paddedMissingIds = Array.from({ length: 50 }, (_, i) => `ch_r2_missing_${i}`);
    const channelIdsWithCrossChunkDup = [
      'ch_r2_email',
      'ch_r2_tg',
      'ch_r2_disabled',
      ...paddedMissingIds,
      'ch_r2_tg',
      'ch_r2_email',
    ];

    await db.insert(notificationPolicies).values({
      id: 'pol_r2_mixed',
      name: 'R2 Mixed Policy',
      channelIdsJson: JSON.stringify(channelIdsWithCrossChunkDup),
      contentMode: 'abnormal_only',
      aggregationMode: 'per_node',
      triggerMode: 'every_run',
      cooldownMin: 60,
      repeatIntervalHr: 0,
      systemAlertsEnabled: 1,
      createdAt: t0,
      updatedAt: t0,
    });

    await db.insert(checkBatches).values({
      id: 'b_r2_mixed',
      planId: null,
      triggerType: 'scheduled',
      mutateHysteresis: 1,
      sendNotifications: 1,
      scheduledForUtc: t0,
      status: 'completed',
      currentStage: 'done',
      ruleVersion: 'v1.0',
      snapshotJson: JSON.stringify({ notificationPolicyId: 'pol_r2_mixed' }),
      deadlineAt: t0 + 300_000,
      startedAt: t0,
      finishedAt: t0 + 1_000,
    });

    for (let i = 0; i < 10; i += 1) {
      await db.insert(nodeBatchSummaries).values({
        id: `nbs_r2_${i}`,
        batchId: 'b_r2_mixed',
        planId: null,
        nodeId: `n_r2_${i}`,
        status: 'endpoint_unreachable',
        ruleVersion: 'v1.0',
        explanationText: longExpl,
        createdAt: t0 + 1_000,
      });
    }

    const notifyPayload: QueueNotifyPayload = {
      type: 'queue_notify',
      batchId: 'b_r2_mixed',
      notificationPolicyId: 'pol_r2_mixed',
    };

    // 1) Initial estimate must deduplicate ch_r2_tg across D1 IN chunks -> 10 (NOT 20!)
    expect(await estimateQueueMessageSubrequests(db, notifyPayload, t0 + 2_000)).toBe(10);

    // 2) Attempt 1: all 10 email_cf sends succeed (0 HTTP cost) while multi-chunk Telegram defers mid-way
    let emailSends = 0;
    let tgFetchCallsAttempt1 = 0;
    await expect(
      handleNotifyMessage(env, notifyPayload, {
        nowMs: t0 + 2_000,
        emailBinding: {
          async send() {
            emailSends += 1;
          },
        },
        fetchImpl: async () => {
          tgFetchCallsAttempt1 += 1;
          return Response.json({ ok: true, result: { message_id: tgFetchCallsAttempt1 } });
        },
      }),
    ).rejects.toThrow(/Too many subrequests/i);

    expect(emailSends).toBe(10);
    expect(tgFetchCallsAttempt1).toBeGreaterThan(0);
    expect(tgFetchCallsAttempt1).toBeLessThanOrEqual(30);

    // Add a synthetic 'sent' log from the now-disabled channel to ensure disabled channel logs are also ignored
    await db.insert(notificationLogs).values({
      id: 'nlog_r2_disabled_sent',
      batchId: 'b_r2_mixed',
      planId: null,
      nodeId: 'n_r2_0',
      channelId: 'ch_r2_disabled',
      alertType: 'node_result',
      status: 'sent',
      attempts: 1,
      errorMessage: null,
      sentAt: t0 + 2_000,
    });

    const logsAfterAttempt1 = await db
      .select()
      .from(notificationLogs)
      .where(eq(notificationLogs.batchId, 'b_r2_mixed'))
      .all();
    const tgSentCountAttempt1 = logsAfterAttempt1.filter(
      (l) => l.channelId === 'ch_r2_tg' && l.status === 'sent',
    ).length;
    const expectedRemainingHttp = 10 - tgSentCountAttempt1;
    expect(expectedRemainingHttp).toBeGreaterThan(0);
    // Total sent logs (10 email_cf + tgSentCountAttempt1 + 1 disabled) exceeds 10,
    // yet retry estimate MUST equal exact remaining HTTP deliveries (NOT collapse to 0!)
    expect(logsAfterAttempt1.length).toBeGreaterThan(10);
    const retryEst = await estimateQueueMessageSubrequests(db, notifyPayload, t0 + 3_000);
    expect(retryEst).toBe(expectedRemainingHttp);

    // 3) Verify handleCheckQueueBatch pre-defers this retry when a preceding message consumes (30 - retryEst + 1) subrequests
    await db.insert(providerAccounts).values({
      id: 'prov_r2',
      providerType: 'globalping',
      name: 'GP-R2',
      enabled: 1,
      priority: 100,
      configJson: '{}',
      capabilitiesJson: '{}',
      createdAt: t0,
      updatedAt: t0,
    });
    await db.insert(checkBatches).values({
      id: 'b_r2_prior_sub',
      planId: null,
      triggerType: 'scheduled',
      mutateHysteresis: 0,
      sendNotifications: 0,
      scheduledForUtc: t0 + 5,
      status: 'running',
      currentStage: 'primary',
      ruleVersion: 'v1.0',
      snapshotJson: '{}',
      deadlineAt: t0 + 300_000,
      startedAt: t0,
    });
    const priorTaskCount = Math.min(29, 30 - retryEst + 1);
    const priorTaskIds: string[] = [];
    for (let i = 0; i < priorTaskCount; i += 1) {
      const tid = `t_r2_prior_${i}`;
      priorTaskIds.push(tid);
      await db.insert(checkTasks).values({
        id: tid,
        batchId: 'b_r2_prior_sub',
        providerAccountId: 'prov_r2',
        targetKey: `p${i}.example.com:443`,
        checkType: 'tcping',
        phase: 'primary',
        targetHost: `p${i}.example.com`,
        targetPort: 443,
        probeSelectionJson: '{"groups":["overseas"]}',
        idempotencyKey: `idem_r2_prior_${i}`,
        stage: 'pending_submit',
        deadlineAt: t0 + 300_000,
        updatedAt: t0,
      });
    }

    const states = [
      { acked: false, retried: false, delaySeconds: undefined as number | undefined },
      { acked: false, retried: false, delaySeconds: undefined as number | undefined },
    ];
    const fakeBatch = {
      queue: 'nodecheck-check-queue',
      messages: [
        {
          id: 'r2_m1',
          timestamp: new Date(t0),
          attempts: 1,
          body: { type: 'queue_submit_chunk', batchId: 'b_r2_prior_sub', taskIds: priorTaskIds } as QueuePayload,
          ack: () => {
            states[0]!.acked = true;
          },
          retry: (o?: QueueRetryOptions) => {
            states[0]!.retried = true;
            states[0]!.delaySeconds = o?.delaySeconds;
          },
        },
        {
          id: 'r2_m2',
          timestamp: new Date(t0),
          attempts: 2,
          body: notifyPayload as QueuePayload,
          ack: () => {
            states[1]!.acked = true;
          },
          retry: (o?: QueueRetryOptions) => {
            states[1]!.retried = true;
            states[1]!.delaySeconds = o?.delaySeconds;
          },
        },
      ],
      ackAll: () => {},
      retryAll: () => {},
    } as unknown as MessageBatch<QueuePayload>;

    let deferredFetchRan = false;
    await handleCheckQueueBatch(fakeBatch, env, {
      nowMs: t0 + 4_000,
      adapterOverride: {
        submitCheck: async () => ({
          mode: 'sync' as const,
          observations: [
            {
              probeCode: 'ov1',
              probeGroup: 'overseas' as const,
              success: true,
              errorClass: 'none' as const,
            },
          ],
          costUnits: 1,
        }),
      },
      fetchImpl: async () => {
        deferredFetchRan = true;
        return Response.json({ ok: true });
      },
    });
    expect(states[0]?.acked).toBe(true);
    expect(states[1]?.retried).toBe(true);
    expect(states[1]?.delaySeconds).toBe(10);
    expect(deferredFetchRan).toBe(false);

    // 4) Isolated retry waves finish remaining Telegram deliveries (each wave <= 30 subrequests) without re-sending email_cf
    let retryAttempt = 0;
    while (retryAttempt < 3) {
      retryAttempt += 1;
      let attemptFetches = 0;
      try {
        await handleNotifyMessage(env, notifyPayload, {
          nowMs: t0 + 14_000 + retryAttempt * 10_000,
          emailBinding: {
            async send() {
              emailSends += 1;
            },
          },
          fetchImpl: async () => {
            attemptFetches += 1;
            return Response.json({ ok: true, result: { message_id: attemptFetches } });
          },
        });
        expect(attemptFetches).toBeLessThanOrEqual(30);
        break;
      } catch (err) {
        expect(String(err)).toMatch(/Too many subrequests/i);
        expect(attemptFetches).toBeLessThanOrEqual(30);
      }
    }
    expect(emailSends).toBe(10); // zero duplicate email_cf sends
    expect(await estimateQueueMessageSubrequests(db, notifyPayload, t0 + 60_000)).toBe(0);
  });
});

describe('Task 5: GFW block scope escalation notifications, cooldown bypass & V0.2.1 template placeholders', () => {
  beforeEach(async () => {
    await resetDb();
  });

  it('port_blocked -> ip_blocked inside confirmed gfw_blocked triggers in BOTH state_change_only and incident_and_recovery AND bypasses cooldownMin', () => {
    const t0 = Date.parse('2026-12-09T04:00:00Z');
    const recentLogs: RecentNotificationLogInput[] = [
      {
        channelId: 'c1',
        nodeId: 'n_gfw_1',
        alertType: 'node_result',
        status: 'sent',
        sentAt: t0,
      },
    ];

    const escalationInput = [
      {
        nodeId: 'n_gfw_1',
        nodeName: 'US-LA-03',
        host: 'us-la.example.com',
        port: 443,
        status: 'gfw_blocked' as const,
        prevStatus: 'gfw_blocked' as const,
        statusChanged: false,
        gfwBlockScope: 'ip_blocked' as const,
        prevGfwBlockScope: 'port_blocked' as const,
        blockScopeEscalationKind: 'port_to_ip' as const,
        remediationHint: 'IP 被墙：海外 TCP 与 ICMP 均正常，但大陆 TCP 与 ICMP 均不可达，建议尝试更换服务器 IP。',
        ipProtocol: 'ipv4' as const,
        cnLatencySummary: '电信 超时 / 联通 超时 / 移动 超时',
        explanationText: '被墙：IP 被墙',
      },
    ] as BatchNodeResultInput[];

    // Within 60min cooldown (only 10min elapsed!): BOTH modes MUST fire and bypass cooldown!
    for (const triggerMode of ['state_change_only', 'incident_and_recovery'] as const) {
      const res = evaluateNotificationPolicyDetailed(
        {
          contentMode: 'abnormal_only',
          aggregationMode: 'per_node',
          triggerMode,
          cooldownMin: 60,
          channelIds: ['c1'],
        },
        escalationInput,
        recentLogs,
        t0 + 10 * 60_000,
      );
      expect(res.dispatches, triggerMode).toHaveLength(1);
      expect(res.suppressed, triggerMode).toHaveLength(0);
      const dispatch = res.dispatches[0]!;
      expect(dispatch.alertType).toBe('node_result');
      expect(dispatch.templateVars['node.gfwBlockScopeLabel']).toBe('被墙 · IP');
      expect(dispatch.templateVars['node.remediationHint']).toContain('更换服务器 IP');
      expect(dispatch.templateVars['node.ipProtocol']).toBe('ipv4');
      expect(dispatch.templateVars['node.cnLatencySummary']).toBe('电信 超时 / 联通 超时 / 移动 超时');
      expect(dispatch.content).toContain('被墙 · IP');
      expect(dispatch.content).toContain('更换服务器 IP');
      expect(dispatch.content).toContain('电信 超时 / 联通 超时 / 移动 超时');
    }
  });

  it('indeterminate_icmp_disabled -> port_blocked | ip_blocked triggers state_change_only (respecting cooldownMin) and stays silent in incident_and_recovery', () => {
    const t0 = Date.parse('2026-12-09T04:00:00Z');
    const recentLogs: RecentNotificationLogInput[] = [
      {
        channelId: 'c1',
        nodeId: 'n_gfw_2',
        alertType: 'node_result',
        status: 'sent',
        sentAt: t0,
      },
    ];

    const resolvedInput = [
      {
        nodeId: 'n_gfw_2',
        nodeName: 'JP-V6-01',
        host: 'jp-v6.example.com',
        port: 443,
        status: 'gfw_blocked' as const,
        prevStatus: 'gfw_blocked' as const,
        statusChanged: false,
        gfwBlockScope: 'port_blocked' as const,
        prevGfwBlockScope: 'indeterminate_icmp_disabled' as const,
        blockScopeEscalationKind: 'indeterminate_to_resolved' as const,
        remediationHint: '端口被墙：服务器禁 Ping，但大陆可连辅助端口 :22 而目标端口不通，建议尝试切换服务端口。',
        ipProtocol: 'ipv6' as const,
      },
    ] as BatchNodeResultInput[];

    // 1) state_change_only INSIDE cooldown (10 min < 60 min) -> suppressed_cooldown!
    const insideCooldown = evaluateNotificationPolicyDetailed(
      {
        contentMode: 'abnormal_only',
        aggregationMode: 'per_node',
        triggerMode: 'state_change_only',
        cooldownMin: 60,
        channelIds: ['c1'],
      },
      resolvedInput,
      recentLogs,
      t0 + 10 * 60_000,
    );
    expect(insideCooldown.dispatches).toHaveLength(0);
    expect(insideCooldown.suppressed).toHaveLength(1);
    expect(insideCooldown.suppressed[0]?.reason).toBe('suppressed_cooldown');

    // 2) state_change_only OUTSIDE cooldown (70 min >= 60 min) -> dispatches!
    const outsideCooldown = evaluateNotificationPolicyDetailed(
      {
        contentMode: 'abnormal_only',
        aggregationMode: 'per_node',
        triggerMode: 'state_change_only',
        cooldownMin: 60,
        channelIds: ['c1'],
      },
      resolvedInput,
      recentLogs,
      t0 + 70 * 60_000,
    );
    expect(outsideCooldown.dispatches).toHaveLength(1);
    expect(outsideCooldown.dispatches[0]?.templateVars['node.gfwBlockScopeLabel']).toBe('被墙 · 端口');
    expect(outsideCooldown.dispatches[0]?.templateVars['node.ipProtocol']).toBe('ipv6');

    // 3) incident_and_recovery -> silent (not a new incident or port_blocked -> ip_blocked escalation)
    const incSilent = evaluateNotificationPolicyDetailed(
      {
        contentMode: 'abnormal_only',
        aggregationMode: 'per_node',
        triggerMode: 'incident_and_recovery',
        cooldownMin: 60,
        channelIds: ['c1'],
      },
      resolvedInput,
      [],
      t0 + 70 * 60_000,
    );
    expect(incSilent.dispatches).toHaveLength(0);
  });

  it('renders {{node.gfwBlockScopeLabel}}, {{node.remediationHint}}, {{node.ipProtocol}}, and {{node.cnLatencySummary}} in webhook templates and handleNotifyMessage end-to-end', async () => {
    const db = createDb(env.DB);
    const t0 = Date.parse('2026-12-09T06:00:00Z');
    const t1 = t0 + 10 * 60_000; // 10 min later (inside 60min cooldown!)

    await db.insert(nodes).values({
      id: 'n_notify_v021',
      name: 'JP-V6-01',
      host: 'jp-v6.example.com',
      port: 443,
      endpointKey: 'jp-v6.example.com:443',
      identityKey: 'id_n_notify_v021',
      transportFamily: 'tcp',
      probeCapability: 'tcp_supported',
      sourceType: 'manual',
      detectedIpProtocol: 'ipv6',
      ipProtocolSource: 'dns_aaaa_only',
      createdAt: t0,
      updatedAt: t0,
    });

    await db.insert(checkPlans).values({
      id: 'plan_notify_v021',
      name: 'V0.2.1 Notify Plan',
      enabled: 1,
      targetSelectorJson: '{"mode":"all"}',
      cronExpr: '*/10 * * * *',
      timezone: 'Asia/Shanghai',
      checkStrategy: 'full',
      stagesConfigJson: '{}',
      pollingConfigJson: '{}',
      thresholdsJson: '{}',
      notificationPolicyId: 'pol_notify_v021',
      createdAt: t0,
      updatedAt: t0,
    });

    const whConfigEnc = await encryptSecret(
      env.APP_MASTER_KEY,
      JSON.stringify({
        url: 'https://hooks.example.com/v021-gfw',
        method: 'POST',
        bodyTemplate:
          '{"scope":"{{node.gfwBlockScopeLabel}}","hint":"{{node.remediationHint}}","proto":"{{node.ipProtocol}}","rtt":"{{node.cnLatencySummary}}"}',
      }),
      'notification_channels:ch_wh_v021:config',
    );
    await db.insert(notificationChannels).values({
      id: 'ch_wh_v021',
      name: 'Webhook V0.2.1',
      channelType: 'webhook',
      enabled: 1,
      configEncrypted: whConfigEnc,
      createdAt: t0,
      updatedAt: t0,
    });

    await db.insert(notificationPolicies).values({
      id: 'pol_notify_v021',
      name: 'Policy V0.2.1',
      channelIdsJson: JSON.stringify(['ch_wh_v021']),
      contentMode: 'abnormal_only',
      aggregationMode: 'per_node',
      triggerMode: 'incident_and_recovery',
      cooldownMin: 60,
      repeatIntervalHr: 0,
      systemAlertsEnabled: 1,
      createdAt: t0,
      updatedAt: t0,
    });

    // Prior batch 1: confirmed gfw_blocked with port_blocked + sent log at t0
    await db.insert(checkBatches).values([
      {
        id: 'b_v021_1',
        planId: 'plan_notify_v021',
        triggerType: 'schedule',
        mutateHysteresis: 1,
        sendNotifications: 1,
        scheduledForUtc: t0,
        status: 'completed',
        currentStage: 'done',
        ruleVersion: 'v2.0',
        snapshotJson: JSON.stringify({ notificationPolicyId: 'pol_notify_v021' }),
        deadlineAt: t0 + 300_000,
        startedAt: t0,
        finishedAt: t0 + 1_000,
      },
      {
        id: 'b_v021_2',
        planId: 'plan_notify_v021',
        triggerType: 'schedule',
        mutateHysteresis: 1,
        sendNotifications: 1,
        scheduledForUtc: t1,
        status: 'completed',
        currentStage: 'done',
        ruleVersion: 'v2.0',
        snapshotJson: JSON.stringify({ notificationPolicyId: 'pol_notify_v021' }),
        deadlineAt: t1 + 300_000,
        startedAt: t1,
        finishedAt: t1 + 1_000,
      },
    ]);

    await db.insert(nodeBatchSummaries).values([
      {
        id: 'nbs_v021_1',
        batchId: 'b_v021_1',
        planId: 'plan_notify_v021',
        nodeId: 'n_notify_v021',
        status: 'gfw_blocked',
        gfwBlockScope: 'port_blocked',
        remediationHint: '端口被墙：建议尝试切换服务端口。',
        ruleVersion: 'v2.0',
        explanationText: '被墙：端口被墙',
        createdAt: t0 + 1_000,
      },
      {
        id: 'nbs_v021_2',
        batchId: 'b_v021_2',
        planId: 'plan_notify_v021',
        nodeId: 'n_notify_v021',
        status: 'gfw_blocked',
        gfwBlockScope: 'ip_blocked',
        remediationHint: 'IP 被墙：建议尝试更换服务器 IP。',
        ruleVersion: 'v2.0',
        explanationText: '被墙：IP 被墙',
        evidenceSummaryJson: JSON.stringify({
          groups: {
            cn_ct: { total: 1, success: 0, failed: 1, successRatePct: 0, avgRttMs: null, minRttMs: null, maxRttMs: null, state: 'group_failed', failedProviderAccountIds: [], controlConfirmedHealthy: true },
            cn_cu: { total: 1, success: 0, failed: 1, successRatePct: 0, avgRttMs: null, minRttMs: null, maxRttMs: null, state: 'group_failed', failedProviderAccountIds: [], controlConfirmedHealthy: true },
            cn_cm: { total: 1, success: 1, failed: 0, successRatePct: 100, avgRttMs: 52, minRttMs: 52, maxRttMs: 52, state: 'group_ok', failedProviderAccountIds: [], controlConfirmedHealthy: null },
          },
        }),
        createdAt: t1 + 1_000,
      },
    ]);

    await db.insert(notificationLogs).values({
      id: 'nlog_v021_prev',
      batchId: 'b_v021_1',
      planId: 'plan_notify_v021',
      nodeId: 'n_notify_v021',
      channelId: 'ch_wh_v021',
      alertType: 'node_result',
      status: 'sent',
      attempts: 1,
      sentAt: t0 + 2_000,
    });

    const deliveredBodies: string[] = [];
    await handleNotifyMessage(
      env,
      { type: 'queue_notify', batchId: 'b_v021_2', planId: 'plan_notify_v021' },
      {
        nowMs: t1 + 2_000,
        fetchImpl: async (_url, init) => {
          deliveredBodies.push(String(init?.body ?? ''));
          return Response.json({ ok: true });
        },
      },
    );

    expect(deliveredBodies).toHaveLength(1);
    const parsed = JSON.parse(deliveredBodies[0]!) as Record<string, string>;
    expect(parsed.scope).toBe('被墙 · IP');
    expect(parsed.hint).toBe('IP 被墙：建议尝试更换服务器 IP。');
    expect(parsed.proto).toBe('ipv6');
    expect(parsed.rtt).toBe('电信 超时 / 联通 超时 / 移动 52ms');
  });

  it('Fix Round 1 (Important #3) & Final Fix Wave (#6): masks non-abnormal statuses (healthy / check_error_indeterminate) to none, preserves Dual-Stack Row 6 endpoint_unreachable + 被墙 · 端口 scope/hint, and renders 正常 -> 被墙 · 端口 on Round 2', async () => {
    const t0 = Date.UTC(2026, 11, 20, 4, 0, 0);

    // 1. Unit check: healthy & check_error_indeterminate stay masked to 'none', while Dual-Stack Row 6 endpoint_unreachable preserves 端点连接失败 + 被墙 · 端口
    expect(maskGfwBlockScopeForStatus('healthy', 'port_blocked')).toBe('none');
    expect(maskRemediationHintForStatus('healthy', '建议换端口')).toBeNull();
    expect(maskGfwBlockScopeForStatus('check_error_indeterminate', 'ip_blocked')).toBe('none');
    expect(maskRemediationHintForStatus('check_error_indeterminate', '建议换 IP')).toBeNull();
    expect(maskGfwBlockScopeForStatus('unsupported_protocol', 'ip_blocked')).toBe('none');
    expect(maskRemediationHintForStatus('unsupported_protocol', '建议换 IP')).toBeNull();

    const unitRes = evaluateNotificationPolicyDetailed(
      {
        contentMode: 'all_nodes',
        aggregationMode: 'per_node',
        triggerMode: 'every_run',
        cooldownMin: 30,
        repeatIntervalHr: 0,
        channelIds: ['ch_i3'],
      },
      [
        {
          nodeId: 'n_r1_healthy',
          nodeName: 'JP-R1-Healthy',
          host: 'r1.example.com',
          port: 443,
          status: 'healthy',
          prevStatus: 'healthy',
          statusChanged: false,
          gfwBlockScope: 'port_blocked',
          remediationHint: '端口被墙：建议尝试切换服务端口。',
          explanationText: '当前处于异常观察期（第 1/2 轮）。',
        },
        {
          nodeId: 'n_dual_row6',
          nodeName: 'US-Dual-Row6',
          host: 'dual-row6.example.com',
          port: 443,
          status: 'endpoint_unreachable',
          prevStatus: 'healthy',
          statusChanged: true,
          gfwBlockScope: 'port_blocked',
          remediationHint: '端口被墙：建议尝试切换服务端口。',
          explanationText: 'IPv4：被墙（被墙 · 端口）；IPv6：端点连接失败。',
        },
      ],
      [],
      t0,
    );

    expect(unitRes.dispatches).toHaveLength(2);
    const healthyDispatch = unitRes.dispatches.find((d) => d.nodeId === 'n_r1_healthy')!;
    expect(healthyDispatch.title).toContain('正常');
    expect(healthyDispatch.title).not.toContain('被墙');
    expect(healthyDispatch.content).toContain('正常');
    expect(healthyDispatch.content).not.toContain('被墙 · 端口');
    expect(healthyDispatch.content).not.toContain('建议：');
    expect(healthyDispatch.templateVars['node.gfwBlockScope']).toBe('none');
    expect(healthyDispatch.templateVars['node.gfwBlockScopeLabel']).toBe('');
    expect(healthyDispatch.templateVars['node.remediationHint']).toBe('');

    const unreachDispatch = unitRes.dispatches.find((d) => d.nodeId === 'n_dual_row6')!;
    expect(unreachDispatch.title).toContain('端点连接失败');
    expect(unreachDispatch.title).toContain('被墙 · 端口');
    expect(unreachDispatch.content).toContain('正常 -> 端点连接失败（被墙 · 端口）');
    expect(unreachDispatch.content).toContain('建议：端口被墙：建议尝试切换服务端口。');
    expect(unreachDispatch.templateVars['node.gfwBlockScope']).toBe('port_blocked');
    expect(unreachDispatch.templateVars['node.gfwBlockScopeLabel']).toBe('被墙 · 端口');
    expect(unreachDispatch.templateVars['node.remediationHint']).toBe('端口被墙：建议尝试切换服务端口。');

    const digest = buildMorningDigest(
      [
        {
          nodeId: 'n_dual_row6',
          nodeName: 'US-Dual-Row6',
          host: 'dual-row6.example.com',
          port: 443,
          status: 'endpoint_unreachable',
          gfwBlockScope: 'port_blocked',
          remediationHint: '端口被墙：建议尝试切换服务端口。',
          suppressedAt: t0,
        },
        {
          nodeId: 'n_indet_leak',
          nodeName: 'SG-Indeterminate',
          host: 'indet.example.com',
          port: 443,
          status: 'check_error_indeterminate',
          gfwBlockScope: 'ip_blocked',
          remediationHint: 'IP 被墙：建议尝试更换服务器 IP。',
          suppressedAt: t0,
        },
      ],
      { nowMs: t0 + 60_000 },
    );
    expect(digest).not.toBeNull();
    expect(digest!.content).toContain('端点连接失败（被墙 · 端口）');
    expect(digest!.content).toContain('建议：端口被墙：建议尝试切换服务端口。');
    expect(digest!.content).not.toContain('被墙 · IP');

    // 2. End-to-end handleNotifyMessage D1 test: Round 1 archived healthy+port_blocked -> Round 2 confirmed gfw_blocked+port_blocked
    const db = createDb(env.DB);
    const encCfg = await encryptSecret(
      env.APP_MASTER_KEY,
      JSON.stringify({
        url: 'https://hooks.example.com/i3',
        method: 'POST',
        bodyTemplate: JSON.stringify({
          title: '{{title}}',
          content: '{{content}}',
          scope: '{{node.gfwBlockScopeLabel}}',
          hint: '{{node.remediationHint}}',
        }),
      }),
      'notification_channels:ch_wh_i3:config',
    );

    await db.insert(notificationChannels).values({
      id: 'ch_wh_i3',
      name: 'Webhook I3',
      channelType: 'webhook',
      enabled: 1,
      configEncrypted: encCfg,
      createdAt: t0,
      updatedAt: t0,
    });

    await db.insert(notificationPolicies).values([
      {
        id: 'pol_i3_r1',
        name: 'Policy I3 Round 1 All Nodes',
        channelIdsJson: JSON.stringify(['ch_wh_i3']),
        contentMode: 'all_nodes',
        aggregationMode: 'per_node',
        triggerMode: 'every_run',
        cooldownMin: 30,
        repeatIntervalHr: 0,
        systemAlertsEnabled: 1,
        createdAt: t0,
        updatedAt: t0,
      },
      {
        id: 'pol_i3_r2',
        name: 'Policy I3 Round 2 State Change',
        channelIdsJson: JSON.stringify(['ch_wh_i3']),
        contentMode: 'abnormal_only',
        aggregationMode: 'per_node',
        triggerMode: 'state_change_only',
        cooldownMin: 30,
        repeatIntervalHr: 0,
        systemAlertsEnabled: 1,
        createdAt: t0,
        updatedAt: t0,
      },
    ]);

    await db.insert(nodes).values({
      id: 'n_i3_e2e',
      identityKey: 'vless|i3-e2e.example.com:443',
      name: 'JP-I3-Observe',
      transportFamily: 'tcp',
      protocolHint: 'vless',
      host: 'i3-e2e.example.com',
      port: 443,
      endpointKey: 'i3-e2e.example.com:443',
      probeCapability: 'tcp_supported',
      detectedIpProtocol: 'ipv4',
      ipProtocolSource: 'dns_a_only',
      enabled: 1,
      sourceType: 'manual',
      sourceStatus: 'active',
      createdAt: t0,
      updatedAt: t0,
    });

    await db.insert(checkPlans).values({
      id: 'plan_i3_e2e',
      name: 'Plan I3 E2E',
      enabled: 1,
      targetSelectorJson: '{"mode":"all"}',
      cronExpr: '*/15 * * * *',
      timezone: 'Asia/Shanghai',
      checkStrategy: 'full',
      enabledCheckTypesJson: JSON.stringify(['tcping', 'icmp_ping']),
      stagesConfigJson: '{}',
      pollingConfigJson: '{}',
      thresholdsJson: JSON.stringify({ failConfirmRounds: 2 }),
      notificationPolicyId: 'pol_i3_r1',
      createdAt: t0,
      updatedAt: t0,
    });

    const t1 = t0 + 45 * 60_000;
    await db.insert(checkBatches).values([
      {
        id: 'b_i3_r1',
        planId: 'plan_i3_e2e',
        triggerType: 'schedule',
        mutateHysteresis: 1,
        sendNotifications: 1,
        scheduledForUtc: t0,
        status: 'completed',
        currentStage: 'done',
        ruleVersion: 'v2.0',
        snapshotJson: JSON.stringify({ notificationPolicyId: 'pol_i3_r1' }),
        deadlineAt: t0 + 300_000,
        startedAt: t0,
        finishedAt: t0 + 1_000,
      },
      {
        id: 'b_i3_r2',
        planId: 'plan_i3_e2e',
        triggerType: 'schedule',
        mutateHysteresis: 1,
        sendNotifications: 1,
        scheduledForUtc: t1,
        status: 'completed',
        currentStage: 'done',
        ruleVersion: 'v2.0',
        snapshotJson: JSON.stringify({ notificationPolicyId: 'pol_i3_r2' }),
        deadlineAt: t1 + 300_000,
        startedAt: t1,
        finishedAt: t1 + 1_000,
      },
    ]);

    await db.insert(nodeBatchSummaries).values([
      {
        id: 'nbs_i3_r1',
        batchId: 'b_i3_r1',
        planId: 'plan_i3_e2e',
        nodeId: 'n_i3_e2e',
        status: 'healthy',
        gfwBlockScope: 'port_blocked',
        remediationHint: '端口被墙：建议尝试切换服务端口。',
        ruleVersion: 'v2.0',
        explanationText: '处于异常观察期（第 1/2 轮）',
        createdAt: t0 + 1_000,
      },
      {
        id: 'nbs_i3_r2',
        batchId: 'b_i3_r2',
        planId: 'plan_i3_e2e',
        nodeId: 'n_i3_e2e',
        status: 'gfw_blocked',
        gfwBlockScope: 'port_blocked',
        remediationHint: '端口被墙：建议尝试切换服务端口。',
        ruleVersion: 'v2.0',
        explanationText: '确认被墙（第 2/2 轮）',
        createdAt: t1 + 1_000,
      },
    ]);

    const r1Bodies: string[] = [];
    await handleNotifyMessage(
      env,
      { type: 'queue_notify', batchId: 'b_i3_r1', planId: 'plan_i3_e2e', notificationPolicyId: 'pol_i3_r1' },
      {
        nowMs: t0 + 2_000,
        fetchImpl: async (_url, init) => {
          r1Bodies.push(String(init?.body ?? ''));
          return Response.json({ ok: true });
        },
      },
    );
    expect(r1Bodies).toHaveLength(1);
    const r1Parsed = JSON.parse(r1Bodies[0]!) as Record<string, string>;
    expect(r1Parsed.title).toContain('正常');
    expect(r1Parsed.content).toContain('正常');
    expect(r1Parsed.content).not.toContain('被墙 · 端口');
    expect(r1Parsed.content).not.toContain('建议：');
    expect(r1Parsed.scope).toBe('');
    expect(r1Parsed.hint).toBe('');

    const r2Bodies: string[] = [];
    await handleNotifyMessage(
      env,
      { type: 'queue_notify', batchId: 'b_i3_r2', planId: 'plan_i3_e2e', notificationPolicyId: 'pol_i3_r2' },
      {
        nowMs: t1 + 2_000,
        fetchImpl: async (_url, init) => {
          r2Bodies.push(String(init?.body ?? ''));
          return Response.json({ ok: true });
        },
      },
    );
    expect(r2Bodies).toHaveLength(1);
    const r2Parsed = JSON.parse(r2Bodies[0]!) as Record<string, string>;
    expect(r2Parsed.content).toContain('正常 -> 被墙 · 端口');
    expect(r2Parsed.content).not.toContain('被墙 · 端口 -> 被墙 · 端口');
    expect(r2Parsed.scope).toBe('被墙 · 端口');
    expect(r2Parsed.hint).toBe('端口被墙：建议尝试切换服务端口。');
  });
});

describe('V1.0.2 Rich-Text Notification Cards & Real Quota Attribution (Requirement 6)', () => {
  beforeEach(async () => {
    await resetDb();
  });

  function makeSampleRichReport(
    overrides?: Partial<NotificationRichReport>,
  ): NotificationRichReport {
    const testedAtMs = Date.parse('2026-12-09T04:00:42Z');
    return {
      kind: 'batch_summary',
      headerTitle: '[亚太巡检] NodeCheck 巡检告警（异常 1 / 共 2）',
      severity: 'critical',
      alertType: 'node_result',
      appVersion: APP_VERSION,
      planName: '亚太巡检',
      triggerLabel: '定时巡检',
      batchId: 'batch_rich_001',
      testedAtMs,
      testedAtFormatted: formatRichTestTimestamp(testedAtMs, 'Asia/Shanghai'),
      timezone: 'Asia/Shanghai',
      durationSec: 42,
      counts: {
        total: 2,
        healthy: 1,
        abnormal: 1,
        gfwBlocked: 1,
        unreachable: 0,
        degraded: 0,
        indeterminate: 0,
        recovered: 0,
      },
      quotaUsage: {
        totalCostUnits: 9,
        totalTasks: 5,
        byProvider: [
          {
            providerAccountId: 'prov_bt',
            providerName: '宝塔拨测',
            providerType: 'bt_probe',
            costUnits: 9,
            taskCount: 2,
          },
          {
            providerAccountId: 'prov_gp',
            providerName: 'Globalping',
            providerType: 'globalping',
            costUnits: 0,
            taskCount: 3,
          },
        ],
        summaryText: formatQuotaUsageSummary({
          totalCostUnits: 9,
          totalTasks: 5,
          byProvider: [
            {
              providerAccountId: 'prov_bt',
              providerName: '宝塔拨测',
              providerType: 'bt_probe',
              costUnits: 9,
              taskCount: 2,
            },
            {
              providerAccountId: 'prov_gp',
              providerName: 'Globalping',
              providerType: 'globalping',
              costUnits: 0,
              taskCount: 3,
            },
          ],
        }),
      },
      nodeResults: [
        {
          nodeDisplayName: 'HK-Core-01 (hk1.example.com:443)',
          ipProtocolLabel: 'IPv4',
          status: 'healthy',
          statusLabel: '正常',
          prevStatusLabel: '正常',
          cnLatencySummary: '电信 38ms / 联通 44ms / 移动 51ms',
          avgRttMs: 44,
          statusTransition: null,
        },
        {
          nodeDisplayName: 'US-LA-02 (us2.example.com:443)',
          ipProtocolLabel: 'IPv6',
          status: 'gfw_blocked',
          statusLabel: '被墙 · 端口',
          prevStatusLabel: '正常',
          cnLatencySummary: '电信 超时 / 联通 超时 / 移动 超时',
          avgRttMs: null,
          statusTransition: '正常 → 被墙 · 端口',
        },
      ],
      abnormalAnalysis: [
        {
          nodeDisplayName: 'US-LA-02 (us2.example.com:443)',
          ipProtocolLabel: 'IPv6',
          status: 'gfw_blocked',
          statusLabel: '被墙 · 端口',
          prevStatusLabel: '正常',
          gfwBlockScopeLabel: '被墙 · 端口',
          cnLatencySummary: '电信 超时 / 联通 超时 / 移动 超时',
          avgRttMs: null,
          explanationText: '被墙：海外 TCP 100% 可达，大陆 TCP 0% 可达，大陆 ICMP 可达。',
          remediationHint: '端口被墙：建议尝试切换服务端口。',
        },
      ],
      ...overrides,
    };
  }

  it('formats test timestamps with timezone fallback, quota summaries, and duration labels cleanly', () => {
    const ts = Date.parse('2026-12-09T04:00:42Z');
    expect(formatRichTestTimestamp(ts, 'Asia/Shanghai')).toBe('2026-12-09 12:00:42 (Asia/Shanghai)');
    expect(formatRichTestTimestamp(ts, 'Invalid/Timezone_XYZ')).toBe('2026-12-09 04:00:42 (UTC)');

    expect(
      formatQuotaUsageSummary({
        totalCostUnits: 9,
        totalTasks: 5,
        byProvider: [
          { providerName: '宝塔拨测', providerType: 'bt_probe', costUnits: 9, taskCount: 2 },
          { providerName: 'Globalping', providerType: 'globalping', costUnits: 0, taskCount: 3 },
        ],
      }),
    ).toBe('共消耗 9 额度（宝塔拨测 9 额度 / 2 任务 · Globalping 免费 / 3 任务）');

    expect(
      formatQuotaUsageSummary({
        totalCostUnits: 0,
        totalTasks: 4,
        byProvider: [],
      }),
    ).toBe('0 付费额度（共 4 任务，均来自免费探针）');

    expect(
      formatQuotaUsageSummary({
        totalCostUnits: 0,
        totalTasks: 0,
        byProvider: [],
      }),
    ).toBe('0 额度');

    expect(formatDurationLabel(42)).toBe('42 秒');
    expect(formatDurationLabel(135)).toBe('2 分 15 秒');
    expect(formatDurationLabel(null)).toBeNull();
  });

  it('sends Feishu interactive card by default with semantic header color, full report sections, V1.0.2 footer, valid HMAC sign, 25-row cap, and text fallback', async () => {
    const nowMs = Date.parse('2026-12-09T04:00:45Z');
    const secret = 'feishu_rich_card_secret_v102';
    const richReport = makeSampleRichReport();
    const capturedBodies: Array<Record<string, unknown>> = [];

    const res = await sendNotificationToChannel(
      {
        id: 'ch_fs_rich',
        channelType: 'feishu',
        config: {
          webhookUrl: 'https://open.feishu.cn/open-apis/bot/v2/hook/rich-card-test',
          secret,
        },
      },
      {
        title: richReport.headerTitle,
        content: 'plain fallback content',
        alertType: 'node_result',
        severity: 'critical',
        richReport,
      },
      {
        nowMs,
        fetchImpl: async (_input, init) => {
          capturedBodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
          return Response.json({ code: 0, msg: 'success' });
        },
      },
    );

    expect(res.ok).toBe(true);
    expect(capturedBodies).toHaveLength(1);
    const capturedBody = capturedBodies[0]!;
    expect(capturedBody['msg_type']).toBe('interactive');
    expect(capturedBody['timestamp']).toBe(String(Math.floor(nowMs / 1000)));
    expect(capturedBody['sign']).toBe(await computeFeishuSign(String(Math.floor(nowMs / 1000)), secret));

    const card = capturedBody['card'] as {
      config: { wide_screen_mode: boolean; enable_forward: boolean };
      header: { template: string; title: { tag: string; content: string } };
      elements: Array<Record<string, unknown>>;
    };
    expect(card.config).toMatchObject({ wide_screen_mode: true, enable_forward: true });
    expect(card.header.template).toBe('red');
    expect(card.header.title.tag).toBe('plain_text');
    expect(card.header.title.content).toContain('巡检告警');

    const serializedCard = JSON.stringify(card);
    expect(serializedCard).toContain('测试时间');
    expect(serializedCard).toContain('2026-12-09 12:00:42 (Asia/Shanghai)');
    expect(serializedCard).toContain('检测计划');
    expect(serializedCard).toContain('42 秒');
    expect(serializedCard).toContain('检测结果概览');
    expect(serializedCard).toContain('本次消耗额度');
    expect(serializedCard).toContain('共消耗 9 额度');
    expect(serializedCard).toContain('宝塔拨测 9 额度 / 2 任务');
    expect(serializedCard).toContain('节点检测结果');
    expect(serializedCard).toContain('HK-Core-01');
    expect(serializedCard).toContain('US-LA-02');
    expect(serializedCard).toContain('电信 38ms / 联通 44ms / 移动 51ms');
    expect(serializedCard).toContain('异常节点分析与建议');
    expect(serializedCard).toContain('端口被墙：建议尝试切换服务端口。');
    expect(serializedCard).toContain(`NodeCheck ${APP_VERSION}`);
    expect(serializedCard).toContain('batch_rich_001');

    // Semantic header color checks: orange (warning), green (recovery & all-healthy), blue (test)
    const warningCard = renderFeishuInteractiveCard(
      {
        title: 'Degraded',
        content: 'warn',
        severity: 'warning',
        alertType: 'node_result',
        richReport: makeSampleRichReport({ severity: 'warning', alertType: 'node_result' }),
      },
      nowMs,
    ) as { card: { header: { template: string } } };
    expect(warningCard.card.header.template).toBe('orange');

    const recoveryCard = renderFeishuInteractiveCard(
      {
        title: 'Recovered',
        content: 'ok',
        severity: 'info',
        alertType: 'recovery',
        richReport: makeSampleRichReport({
          severity: 'info',
          alertType: 'recovery',
          counts: { total: 1, healthy: 1, abnormal: 0, gfwBlocked: 0, unreachable: 0, degraded: 0, indeterminate: 0, recovered: 1 },
          abnormalAnalysis: [],
        }),
      },
      nowMs,
    ) as { card: { header: { template: string } } };
    expect(recoveryCard.card.header.template).toBe('green');

    const allHealthyCard = renderFeishuInteractiveCard(
      {
        title: 'All Healthy',
        content: 'ok',
        severity: 'info',
        alertType: 'node_result',
        richReport: makeSampleRichReport({
          severity: 'info',
          alertType: 'node_result',
          counts: { total: 2, healthy: 2, abnormal: 0, gfwBlocked: 0, unreachable: 0, degraded: 0, indeterminate: 0, recovered: 0 },
          abnormalAnalysis: [],
        }),
      },
      nowMs,
    ) as { card: { header: { template: string } } };
    expect(allHealthyCard.card.header.template).toBe('green');

    const testCard = renderFeishuInteractiveCard(
      {
        title: 'Test',
        content: 'test',
        severity: 'info',
        alertType: 'test',
        richReport: makeSampleRichReport({
          kind: 'test',
          severity: 'info',
          alertType: 'test',
          counts: { total: 0, healthy: 0, abnormal: 0, gfwBlocked: 0, unreachable: 0, degraded: 0, indeterminate: 0, recovered: 0 },
          nodeResults: [],
          abnormalAnalysis: [],
        }),
      },
      nowMs,
    ) as { card: { header: { template: string } } };
    expect(testCard.card.header.template).toBe('blue');

    // Row cap at 25 nodes & stays safely under 30 KB JSON limit
    const manyNodes = Array.from({ length: 32 }, (_, i) => ({
      nodeDisplayName: `Node-${i} (n${i}.example.com:443)`,
      ipProtocolLabel: 'IPv4',
      status: 'healthy' as const,
      statusLabel: '正常',
      prevStatusLabel: '正常',
      cnLatencySummary: '电信 40ms / 联通 45ms / 移动 50ms',
      avgRttMs: 45,
      statusTransition: null,
    }));
    const cappedCard = renderFeishuInteractiveCard(
      {
        title: 'Large Batch',
        content: 'large',
        richReport: makeSampleRichReport({
          nodeResults: manyNodes,
          abnormalAnalysis: [],
          counts: { total: 32, healthy: 32, abnormal: 0, gfwBlocked: 0, unreachable: 0, degraded: 0, indeterminate: 0, recovered: 0 },
        }),
      },
      nowMs,
    );
    const cappedJson = JSON.stringify(cappedCard);
    expect(cappedJson).toContain('其余 7 个节点请在控制台查看');
    expect(utf8Encoder.encode(cappedJson).byteLength).toBeLessThan(30_000);

    // Explicit msgType: 'text' falls back to legacy plain-text payload
    let textPayload: Record<string, unknown> | null = null;
    const textRes = await sendNotificationToChannel(
      {
        id: 'ch_fs_text',
        channelType: 'feishu',
        config: {
          webhookUrl: 'https://open.feishu.cn/open-apis/bot/v2/hook/text-fallback',
          msgType: 'text',
        },
      },
      {
        title: 'Legacy Title',
        content: 'Legacy Body',
        richReport,
      },
      {
        nowMs,
        fetchImpl: async (_input, init) => {
          textPayload = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
          return Response.json({ code: 0, msg: 'success' });
        },
      },
    );
    expect(textRes.ok).toBe(true);
    expect(textPayload).toEqual({
      msg_type: 'text',
      content: { text: 'Legacy Title\nLegacy Body' },
    });
  });

  it('sends Telegram HTML rich report with XSS escaping and balanced-tag chunk splitting <= 4096 chars, and respects explicit text opt-out', async () => {
    const nowMs = Date.parse('2026-12-09T04:00:45Z');
    const longMultiLineExpl = Array.from(
      { length: 220 },
      (_, i) => `Line-${i}: <script>alert("xss")</script> & 异常链路详情（大陆 TCP 超时，海外正常）`,
    ).join('\n');

    const xssReport = makeSampleRichReport({
      nodeResults: [
        {
          nodeDisplayName: '<script>evil&node</script> (a.example.com:443)',
          ipProtocolLabel: 'IPv4',
          status: 'gfw_blocked',
          statusLabel: '被墙 · IP',
          prevStatusLabel: '正常',
          cnLatencySummary: '电信 超时 / 联通 超时 / 移动 超时',
          avgRttMs: null,
          statusTransition: '正常 → 被墙 · IP',
        },
      ],
      abnormalAnalysis: [
        {
          nodeDisplayName: '<script>evil&node</script> (a.example.com:443)',
          ipProtocolLabel: 'IPv4',
          status: 'gfw_blocked',
          statusLabel: '被墙 · IP',
          prevStatusLabel: '正常',
          gfwBlockScopeLabel: '被墙 · IP',
          cnLatencySummary: '电信 超时 / 联通 超时 / 移动 超时',
          avgRttMs: null,
          explanationText: longMultiLineExpl,
          remediationHint: '请更换 <IP> & 重新验证。',
        },
      ],
    });

    const sentPayloads: Array<Record<string, unknown>> = [];
    const res = await sendNotificationToChannel(
      {
        id: 'ch_tg_rich',
        channelType: 'telegram',
        config: { botToken: '123456:AA_RICH_TEST', chatId: '-100888' },
      },
      {
        title: xssReport.headerTitle,
        content: 'fallback',
        alertType: 'node_result',
        severity: 'critical',
        richReport: xssReport,
      },
      {
        nowMs,
        fetchImpl: async (_input, init) => {
          sentPayloads.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
          return Response.json({ ok: true, result: { message_id: sentPayloads.length } });
        },
      },
    );

    expect(res.ok).toBe(true);
    expect(sentPayloads.length).toBeGreaterThan(1);
    for (const p of sentPayloads) {
      expect(p.parse_mode).toBe('HTML');
      const chunk = String(p.text);
      expect(chunk.length).toBeLessThanOrEqual(4096);
      expect(chunk).not.toContain('<script>');
      // Every tag opened in a chunk must be closed in that same chunk
      for (const tag of ['b', 'code', 'i', 'blockquote']) {
        const opens = (chunk.match(new RegExp(`<${tag}>`, 'g')) ?? []).length;
        const closes = (chunk.match(new RegExp(`</${tag}>`, 'g')) ?? []).length;
        expect(opens, `balanced <${tag}>`).toBe(closes);
      }
    }

    const joined = sentPayloads.map((p) => String(p.text)).join('\n');
    expect(joined).toContain('&lt;script&gt;evil&amp;node&lt;/script&gt;');
    expect(joined).toContain('<blockquote>');
    expect(joined).toContain('测试时间');
    expect(joined).toContain('本次消耗额度');
    expect(joined).toContain('共消耗 9 额度');
    expect(joined).toContain(`NodeCheck ${APP_VERSION}`);

    // Explicit parseMode: 'text' opts out of HTML
    const plainPayloads: Array<Record<string, unknown>> = [];
    const plainRes = await sendNotificationToChannel(
      {
        id: 'ch_tg_plain',
        channelType: 'telegram',
        config: { botToken: '123456:AA_RICH_TEST', chatId: '-100888', parseMode: 'text' },
      },
      {
        title: 'Plain Title',
        content: 'Plain Body',
        richReport: makeSampleRichReport(),
      },
      {
        nowMs,
        fetchImpl: async (_input, init) => {
          plainPayloads.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>);
          return Response.json({ ok: true, result: { message_id: 1 } });
        },
      },
    );
    expect(plainRes.ok).toBe(true);
    expect(plainPayloads[0]?.parse_mode).toBeUndefined();
    expect(plainPayloads[0]?.text).toBe('Plain Title\nPlain Body');
  });

  it('sends WeCom rich Markdown when msgType=markdown with <= 4096 UTF-8 byte chunking', async () => {
    const nowMs = Date.parse('2026-12-09T04:00:45Z');
    const longCjkExpl = Array.from(
      { length: 90 },
      (_, i) => `诊断详情-${i}：海外探针连接正常，但大陆电信联通移动全部超时，触发跨境封锁告警`,
    ).join('\n');
    const richReport = makeSampleRichReport({
      abnormalAnalysis: [
        {
          ...makeSampleRichReport().abnormalAnalysis[0]!,
          explanationText: longCjkExpl,
        },
      ],
    });

    const payloads: Array<{ msgtype: string; markdown?: { content: string } }> = [];
    const res = await sendNotificationToChannel(
      {
        id: 'ch_wc_md',
        channelType: 'wecom',
        config: {
          webhookUrl: 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=wecom_md_key_123',
          msgType: 'markdown',
        },
      },
      {
        title: richReport.headerTitle,
        content: 'fallback',
        richReport,
      },
      {
        nowMs,
        fetchImpl: async (_input, init) => {
          payloads.push(
            JSON.parse(String(init?.body ?? '{}')) as { msgtype: string; markdown?: { content: string } },
          );
          return Response.json({ errcode: 0, errmsg: 'ok' });
        },
      },
    );

    expect(res.ok).toBe(true);
    expect(payloads.length).toBeGreaterThan(1);
    for (const p of payloads) {
      expect(p.msgtype).toBe('markdown');
      const content = p.markdown?.content ?? '';
      expect(utf8Encoder.encode(content).byteLength).toBeLessThanOrEqual(4096);
    }
    const allMd = payloads.map((p) => p.markdown?.content ?? '').join('\n');
    expect(allMd).toContain('###');
    expect(allMd).toContain('<font color=');
    expect(allMd).toContain('测试时间');
    expect(allMd).toContain('本次消耗额度');
    expect(allMd).toContain('共消耗 9 额度');
    expect(allMd).toContain('异常节点分析');
    expect(allMd).toContain(`NodeCheck ${APP_VERSION}`);

    // Direct helper check
    const renderedChunks = renderWeComMarkdownMessages(
      { title: richReport.headerTitle, content: 'x', richReport },
      nowMs,
    );
    expect(renderedChunks.every((c) => utf8Encoder.encode(c).byteLength <= 4096)).toBe(true);
  });

  it('sends escaped HTML report cards alongside plain text for email_cf, email_resend, email_brevo, and supports PushPlus & Apprise rich templates', async () => {
    const nowMs = Date.parse('2026-12-09T04:00:45Z');
    const xssReport = makeSampleRichReport({
      nodeResults: [
        {
          nodeDisplayName: '<img src=x onerror=alert(1)> & HK-1',
          ipProtocolLabel: '双栈',
          status: 'gfw_blocked',
          statusLabel: '被墙 · 端口',
          prevStatusLabel: '正常',
          cnLatencySummary: '电信 超时 / 联通 50ms / 移动 超时',
          avgRttMs: 50,
          statusTransition: '正常 → 被墙 · 端口',
        },
      ],
      abnormalAnalysis: [
        {
          nodeDisplayName: '<img src=x onerror=alert(1)> & HK-1',
          ipProtocolLabel: '双栈',
          status: 'gfw_blocked',
          statusLabel: '被墙 · 端口',
          prevStatusLabel: '正常',
          gfwBlockScopeLabel: '被墙 · 端口',
          cnLatencySummary: '电信 超时 / 联通 50ms / 移动 超时',
          avgRttMs: 50,
          explanationText: '包含 <script>bad()</script> 的分析文本',
          remediationHint: '建议更换端口',
        },
      ],
    });
    const richMsg: NotificationMessage = {
      title: xssReport.headerTitle,
      content: 'Plain text summary',
      alertType: 'node_result',
      severity: 'critical',
      richReport: xssReport,
    };

    // 1) email_cf
    const cfPayloads: Array<Record<string, unknown>> = [];
    const cfRes = await sendNotificationToChannel(
      {
        id: 'ch_em_cf',
        channelType: 'email_cf',
        config: { from: 'noreply@nodecheck.example', to: 'ops@nodecheck.example' },
      },
      richMsg,
      {
        nowMs,
        emailBinding: {
          async send(payload) {
            cfPayloads.push(payload as Record<string, unknown>);
          },
        },
      },
    );
    expect(cfRes.ok).toBe(true);
    expect(cfPayloads[0]?.text).toBe('Plain text summary');
    const cfHtml = String(cfPayloads[0]?.html ?? '');
    expect(cfHtml).toContain('<table');
    expect(cfHtml).toContain('2026-12-09 12:00:42 (Asia/Shanghai)');
    expect(cfHtml).toContain('共消耗 9 额度');
    expect(cfHtml).toContain('建议更换端口');
    expect(cfHtml).toContain(`NodeCheck ${APP_VERSION}`);
    expect(cfHtml).not.toContain('<img src=x');
    expect(cfHtml).not.toContain('<script>bad()');
    expect(cfHtml).toContain('&lt;img src=x onerror=alert(1)&gt; &amp; HK-1');

    // 2) email_resend
    let resendBody: Record<string, unknown> | null = null;
    const resendRes = await sendNotificationToChannel(
      {
        id: 'ch_em_rs',
        channelType: 'email_resend',
        config: { apiKey: 're_test_key', from: 'noreply@nodecheck.example', to: 'ops@nodecheck.example' },
      },
      richMsg,
      {
        nowMs,
        fetchImpl: async (_url, init) => {
          resendBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
          return Response.json({ id: 'em_1' });
        },
      },
    );
    expect(resendRes.ok).toBe(true);
    expect(resendBody?.['text']).toBe('Plain text summary');
    expect(String(resendBody?.['html'] ?? '')).toContain('共消耗 9 额度');

    // 3) email_brevo
    let brevoBody: Record<string, unknown> | null = null;
    const brevoRes = await sendNotificationToChannel(
      {
        id: 'ch_em_br',
        channelType: 'email_brevo',
        config: { apiKey: 'xkeysib_test', from: 'noreply@nodecheck.example', to: 'ops@nodecheck.example' },
      },
      richMsg,
      {
        nowMs,
        fetchImpl: async (_url, init) => {
          brevoBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
          return Response.json({ messageId: '<m@b>' });
        },
      },
    );
    expect(brevoRes.ok).toBe(true);
    expect(brevoBody?.['textContent']).toBe('Plain text summary');
    expect(String(brevoBody?.['htmlContent'] ?? '')).toContain('共消耗 9 额度');

    // 4) PushPlus html & markdown templates when richReport is present
    let ppHtmlBody: Record<string, unknown> | null = null;
    await sendNotificationToChannel(
      { id: 'ch_pp_html', channelType: 'pushplus', config: { token: 'pp_tok_1234', template: 'html' } },
      richMsg,
      {
        nowMs,
        fetchImpl: async (_url, init) => {
          ppHtmlBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
          return Response.json({ code: 200, msg: 'ok' });
        },
      },
    );
    expect(String(ppHtmlBody?.['content'] ?? '')).toContain('<table');
    expect(String(ppHtmlBody?.['content'] ?? '')).toContain('共消耗 9 额度');

    let ppMdBody: Record<string, unknown> | null = null;
    await sendNotificationToChannel(
      { id: 'ch_pp_md', channelType: 'pushplus', config: { token: 'pp_tok_1234', template: 'markdown' } },
      richMsg,
      {
        nowMs,
        fetchImpl: async (_url, init) => {
          ppMdBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
          return Response.json({ code: 200, msg: 'ok' });
        },
      },
    );
    expect(String(ppMdBody?.['content'] ?? '')).toContain('## ');
    expect(String(ppMdBody?.['content'] ?? '')).toContain('测试时间');
    expect(String(ppMdBody?.['content'] ?? '')).toContain('共消耗 9 额度');

    // 5) Apprise html & markdown formats when richReport is present
    let apMdBody: Record<string, unknown> | null = null;
    await sendNotificationToChannel(
      {
        id: 'ch_ap_md',
        channelType: 'apprise',
        config: { url: 'https://apprise.example.com/notify', format: 'markdown' },
      },
      richMsg,
      {
        nowMs,
        fetchImpl: async (_url, init) => {
          apMdBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
          return Response.json({ error: null });
        },
      },
    );
    expect(String(apMdBody?.['body'] ?? '')).toBe(renderRichMarkdownReport(richMsg, nowMs));

    let apHtmlBody: Record<string, unknown> | null = null;
    await sendNotificationToChannel(
      {
        id: 'ch_ap_html',
        channelType: 'apprise',
        config: { url: 'https://apprise.example.com/notify', format: 'html' },
      },
      richMsg,
      {
        nowMs,
        fetchImpl: async (_url, init) => {
          apHtmlBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
          return Response.json({ error: null });
        },
      },
    );
    expect(String(apHtmlBody?.['body'] ?? '')).toBe(renderEmailHtmlReport(richMsg, nowMs));
  });

  it('end-to-end handleNotifyMessage aggregates real D1 check_tasks.cost_units across providers and delivers rich Feishu, Telegram, and Email cards', async () => {
    const db = createDb(env.DB);
    const t0 = Date.parse('2026-12-09T04:00:00Z'); // 12:00:00 Asia/Shanghai
    const tFinished = t0 + 42_000; // 12:00:42 Asia/Shanghai (42s duration)

    // Seed providers: Baota (paid credits) + Globalping (free)
    await db.insert(providerAccounts).values([
      {
        id: 'prov_bt_e2e',
        providerType: 'bt_probe',
        name: '宝塔拨测',
        enabled: 1,
        priority: 100,
        configJson: '{}',
        capabilitiesJson: '{}',
        createdAt: t0,
        updatedAt: t0,
      },
      {
        id: 'prov_gp_e2e',
        providerType: 'globalping',
        name: 'Globalping',
        enabled: 1,
        priority: 90,
        configJson: '{}',
        capabilitiesJson: '{}',
        createdAt: t0,
        updatedAt: t0,
      },
    ]);

    // Seed 2 nodes (1 healthy IPv4, 1 gfw_blocked IPv6)
    await db.insert(nodes).values([
      {
        id: 'n_rich_ok',
        name: 'HK-Edge-01',
        host: 'hk1.example.com',
        port: 443,
        endpointKey: 'hk1.example.com:443',
        identityKey: 'id_n_rich_ok',
        transportFamily: 'tcp',
        probeCapability: 'tcp_supported',
        sourceType: 'manual',
        detectedIpProtocol: 'ipv4',
        ipProtocolSource: 'dns_a_only',
        createdAt: t0,
        updatedAt: t0,
      },
      {
        id: 'n_rich_gfw',
        name: 'US-LA-02',
        host: 'us2.example.com',
        port: 443,
        endpointKey: 'us2.example.com:443',
        identityKey: 'id_n_rich_gfw',
        transportFamily: 'tcp',
        probeCapability: 'tcp_supported',
        sourceType: 'manual',
        detectedIpProtocol: 'ipv6',
        ipProtocolSource: 'dns_aaaa_only',
        createdAt: t0,
        updatedAt: t0,
      },
    ]);

    // Seed Feishu + Telegram + Resend Email channels
    const fsSecret = 'e2e_feishu_rich_secret';
    await db.insert(notificationChannels).values([
      {
        id: 'ch_e2e_fs',
        name: 'E2E Feishu',
        channelType: 'feishu',
        enabled: 1,
        configEncrypted: await encryptSecret(
          env.APP_MASTER_KEY,
          JSON.stringify({
            webhookUrl: 'https://open.feishu.cn/open-apis/bot/v2/hook/e2e-rich',
            secret: fsSecret,
          }),
          'notification_channels:ch_e2e_fs:config',
        ),
        createdAt: t0,
        updatedAt: t0,
      },
      {
        id: 'ch_e2e_tg',
        name: 'E2E Telegram',
        channelType: 'telegram',
        enabled: 1,
        configEncrypted: await encryptSecret(
          env.APP_MASTER_KEY,
          JSON.stringify({ botToken: '777888:AA_E2E_RICH_TG', chatId: '-100777' }),
          'notification_channels:ch_e2e_tg:config',
        ),
        createdAt: t0,
        updatedAt: t0,
      },
      {
        id: 'ch_e2e_em',
        name: 'E2E Resend',
        channelType: 'email_resend',
        enabled: 1,
        configEncrypted: await encryptSecret(
          env.APP_MASTER_KEY,
          JSON.stringify({
            apiKey: 're_e2e_rich_key',
            from: 'alerts@nodecheck.example',
            to: 'ops@nodecheck.example',
          }),
          'notification_channels:ch_e2e_em:config',
        ),
        createdAt: t0,
        updatedAt: t0,
      },
    ]);

    await db.insert(notificationPolicies).values({
      id: 'pol_e2e_rich',
      name: 'E2E Rich Policy',
      channelIdsJson: JSON.stringify(['ch_e2e_fs', 'ch_e2e_tg', 'ch_e2e_em']),
      contentMode: 'all_nodes',
      aggregationMode: 'batch_summary',
      triggerMode: 'every_run',
      cooldownMin: 60,
      repeatIntervalHr: 0,
      systemAlertsEnabled: 1,
      createdAt: t0,
      updatedAt: t0,
    });

    await db.insert(checkPlans).values({
      id: 'plan_e2e_rich',
      name: '亚太核心巡检',
      enabled: 1,
      targetSelectorJson: '{"mode":"all"}',
      cronExpr: '*/15 * * * *',
      timezone: 'Asia/Shanghai',
      checkStrategy: 'full',
      stagesConfigJson: '{}',
      pollingConfigJson: '{}',
      thresholdsJson: '{}',
      notificationPolicyId: 'pol_e2e_rich',
      createdAt: t0,
      updatedAt: t0,
    });

    await db.insert(checkBatches).values({
      id: 'batch_e2e_rich',
      planId: 'plan_e2e_rich',
      triggerType: 'scheduled',
      mutateHysteresis: 1,
      sendNotifications: 1,
      scheduledForUtc: t0,
      status: 'completed',
      currentStage: 'done',
      ruleVersion: 'v2.0',
      snapshotJson: JSON.stringify({ planName: '亚太核心巡检', notificationPolicyId: 'pol_e2e_rich' }),
      totalTasks: 4,
      completedTasks: 4,
      failedTasks: 0,
      deadlineAt: t0 + 300_000,
      startedAt: t0,
      finishedAt: tFinished,
    });

    // Seed real check_tasks with cost_units: Baota (4 + 5 = 9 credits, 2 tasks) + Globalping (0 + 0 = 0, 2 tasks)
    await db.insert(checkTasks).values([
      {
        id: 'task_bt_1',
        batchId: 'batch_e2e_rich',
        providerAccountId: 'prov_bt_e2e',
        targetKey: 'hk1.example.com:443',
        checkType: 'tcping',
        phase: 'primary',
        targetHost: 'hk1.example.com',
        targetPort: 443,
        probeSelectionJson: '{"groups":["cn_ct","cn_cu","cn_cm"]}',
        idempotencyKey: 'idem_rich_bt_1',
        stage: 'completed',
        costUnits: 4,
        deadlineAt: t0 + 300_000,
        updatedAt: tFinished,
      },
      {
        id: 'task_bt_2',
        batchId: 'batch_e2e_rich',
        providerAccountId: 'prov_bt_e2e',
        targetKey: 'us2.example.com:443',
        checkType: 'tcping',
        phase: 'primary',
        targetHost: 'us2.example.com',
        targetPort: 443,
        probeSelectionJson: '{"groups":["cn_ct","cn_cu","cn_cm"]}',
        idempotencyKey: 'idem_rich_bt_2',
        stage: 'completed',
        costUnits: 5,
        deadlineAt: t0 + 300_000,
        updatedAt: tFinished,
      },
      {
        id: 'task_gp_1',
        batchId: 'batch_e2e_rich',
        providerAccountId: 'prov_gp_e2e',
        targetKey: 'hk1.example.com:443',
        checkType: 'tcping',
        phase: 'review',
        targetHost: 'hk1.example.com',
        targetPort: 443,
        probeSelectionJson: '{"groups":["overseas"]}',
        idempotencyKey: 'idem_rich_gp_1',
        stage: 'completed',
        costUnits: 0,
        deadlineAt: t0 + 300_000,
        updatedAt: tFinished,
      },
      {
        id: 'task_gp_2',
        batchId: 'batch_e2e_rich',
        providerAccountId: 'prov_gp_e2e',
        targetKey: 'us2.example.com:443',
        checkType: 'tcping',
        phase: 'review',
        targetHost: 'us2.example.com',
        targetPort: 443,
        probeSelectionJson: '{"groups":["overseas"]}',
        idempotencyKey: 'idem_rich_gp_2',
        stage: 'completed',
        costUnits: 0,
        deadlineAt: t0 + 300_000,
        updatedAt: tFinished,
      },
    ]);

    await db.insert(nodeBatchSummaries).values([
      {
        id: 'nbs_rich_ok',
        batchId: 'batch_e2e_rich',
        planId: 'plan_e2e_rich',
        nodeId: 'n_rich_ok',
        status: 'healthy',
        gfwBlockScope: 'none',
        ruleVersion: 'v2.0',
        cnTcpSuccessRate: 100,
        overseasTcpSuccessRate: 100,
        avgRttMs: 44,
        explanationText: '节点正常：大陆三网与海外探针全部可达',
        evidenceSummaryJson: JSON.stringify({
          groups: {
            cn_ct: { total: 1, success: 1, failed: 0, successRatePct: 100, avgRttMs: 38, minRttMs: 38, maxRttMs: 38, state: 'group_ok', failedProviderAccountIds: [], controlConfirmedHealthy: null },
            cn_cu: { total: 1, success: 1, failed: 0, successRatePct: 100, avgRttMs: 44, minRttMs: 44, maxRttMs: 44, state: 'group_ok', failedProviderAccountIds: [], controlConfirmedHealthy: null },
            cn_cm: { total: 1, success: 1, failed: 0, successRatePct: 100, avgRttMs: 51, minRttMs: 51, maxRttMs: 51, state: 'group_ok', failedProviderAccountIds: [], controlConfirmedHealthy: null },
          },
        }),
        createdAt: tFinished,
      },
      {
        id: 'nbs_rich_gfw',
        batchId: 'batch_e2e_rich',
        planId: 'plan_e2e_rich',
        nodeId: 'n_rich_gfw',
        status: 'gfw_blocked',
        gfwBlockScope: 'port_blocked',
        remediationHint: '端口被墙：建议尝试切换服务端口。',
        ruleVersion: 'v2.0',
        cnTcpSuccessRate: 0,
        overseasTcpSuccessRate: 100,
        avgRttMs: null,
        explanationText: '被墙：大陆 TCP 全部超时，海外 TCP 与大陆 ICMP 正常',
        evidenceSummaryJson: JSON.stringify({
          groups: {
            cn_ct: { total: 1, success: 0, failed: 1, successRatePct: 0, avgRttMs: null, minRttMs: null, maxRttMs: null, state: 'group_failed', failedProviderAccountIds: [], controlConfirmedHealthy: true },
            cn_cu: { total: 1, success: 0, failed: 1, successRatePct: 0, avgRttMs: null, minRttMs: null, maxRttMs: null, state: 'group_failed', failedProviderAccountIds: [], controlConfirmedHealthy: true },
            cn_cm: { total: 1, success: 0, failed: 1, successRatePct: 0, avgRttMs: null, minRttMs: null, maxRttMs: null, state: 'group_failed', failedProviderAccountIds: [], controlConfirmedHealthy: true },
          },
        }),
        createdAt: tFinished,
      },
    ]);

    let feishuBody: Record<string, unknown> | null = null;
    let telegramBody: Record<string, unknown> | null = null;
    let resendBody: Record<string, unknown> | null = null;

    await handleNotifyMessage(
      env,
      { type: 'queue_notify', batchId: 'batch_e2e_rich', planId: 'plan_e2e_rich' },
      {
        nowMs: tFinished + 1_000,
        fetchImpl: async (input, init) => {
          const url = String(input);
          const parsed = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
          if (url.includes('open.feishu.cn')) {
            feishuBody = parsed;
            return Response.json({ code: 0, msg: 'success' });
          }
          if (url.includes('api.telegram.org')) {
            telegramBody = parsed;
            return Response.json({ ok: true, result: { message_id: 1 } });
          }
          if (url.includes('api.resend.com')) {
            resendBody = parsed;
            return Response.json({ id: 'em_e2e_1' });
          }
          return Response.json({ ok: true });
        },
      },
    );

    // 1) Feishu Interactive Card assertions
    expect(feishuBody).not.toBeNull();
    expect(feishuBody?.['msg_type']).toBe('interactive');
    expect(feishuBody?.['sign']).toBe(
      await computeFeishuSign(String(Math.floor((tFinished + 1_000) / 1000)), fsSecret),
    );
    const fsJson = JSON.stringify(feishuBody);
    expect(fsJson).toContain('"template":"red"');
    expect(fsJson).toContain('2026-12-09 12:00:42 (Asia/Shanghai)');
    expect(fsJson).toContain('亚太核心巡检');
    expect(fsJson).toContain('42 秒');
    expect(fsJson).toContain('HK-Edge-01');
    expect(fsJson).toContain('US-LA-02');
    expect(fsJson).toContain('电信 38ms / 联通 44ms / 移动 51ms');
    expect(fsJson).toContain('端口被墙：建议尝试切换服务端口。');
    expect(fsJson).toContain('共消耗 9 额度（宝塔拨测 9 额度 / 2 任务 · Globalping 免费 / 2 任务）');
    expect(fsJson).toContain(`NodeCheck ${APP_VERSION}`);

    // 2) Telegram HTML assertions
    expect(telegramBody).not.toBeNull();
    expect(telegramBody?.['parse_mode']).toBe('HTML');
    const tgText = String(telegramBody?.['text'] ?? '');
    expect(tgText).toContain('2026-12-09 12:00:42 (Asia/Shanghai)');
    expect(tgText).toContain('共消耗 9 额度（宝塔拨测 9 额度 / 2 任务 · Globalping 免费 / 2 任务）');
    expect(tgText).toContain('<blockquote>');
    expect(tgText).toContain('端口被墙：建议尝试切换服务端口。');
    expect(tgText).toContain(`NodeCheck ${APP_VERSION}`);

    // 3) Email HTML assertions
    expect(resendBody).not.toBeNull();
    const emHtml = String(resendBody?.['html'] ?? '');
    expect(emHtml).toContain('2026-12-09 12:00:42 (Asia/Shanghai)');
    expect(emHtml).toContain('共消耗 9 额度（宝塔拨测 9 额度 / 2 任务 · Globalping 免费 / 2 任务）');
    expect(emHtml).toContain('HK-Edge-01');
    expect(emHtml).toContain('US-LA-02');
    expect(emHtml).toContain('端口被墙：建议尝试切换服务端口。');
    expect(emHtml).toContain(`NodeCheck ${APP_VERSION}`);

    // Also verify policy evaluateNotificationPolicyDetailed with 5th batchMeta arg populates templateVars & plain content
    const meta: NotificationBatchMetadata = {
      testedAtMs: tFinished,
      startedAtMs: t0,
      finishedAtMs: tFinished,
      timezone: 'Asia/Shanghai',
      triggerType: 'scheduled',
      quotaUsage: {
        totalCostUnits: 9,
        totalTasks: 4,
        byProvider: [
          { providerName: '宝塔拨测', providerType: 'bt_probe', costUnits: 9, taskCount: 2 },
          { providerName: 'Globalping', providerType: 'globalping', costUnits: 0, taskCount: 2 },
        ],
        summaryText: '共消耗 9 额度（宝塔拨测 9 额度 / 2 任务 · Globalping 免费 / 2 任务）',
      },
    };
    const evalRes = evaluateNotificationPolicyDetailed(
      {
        contentMode: 'all_nodes',
        aggregationMode: 'batch_summary',
        triggerMode: 'every_run',
        cooldownMin: 60,
        channelIds: ['c1'],
      },
      [
        {
          nodeId: 'n1',
          nodeName: 'HK-1',
          status: 'healthy',
          prevStatus: 'healthy',
          statusChanged: false,
        },
      ],
      [],
      tFinished,
      meta,
    );
    expect(evalRes.dispatches).toHaveLength(1);
    const dispatch = evalRes.dispatches[0]!;
    expect(dispatch.richReport).toBeDefined();
    expect(dispatch.templateVars.appVersion).toBe(APP_VERSION);
    expect(dispatch.templateVars.totalCostUnits).toBe(9);
    expect(dispatch.templateVars.testedAt).toBe('2026-12-09 12:00:42 (Asia/Shanghai)');
    expect(dispatch.content).toContain('测试时间：2026-12-09 12:00:42 (Asia/Shanghai)');
    expect(dispatch.content).toContain('消耗额度：共消耗 9 额度');
  });
});





