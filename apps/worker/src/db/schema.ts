import {
  index,
  integer,
  primaryKey,
  real,
  sqliteTable,
  text,
  unique,
} from 'drizzle-orm/sqlite-core';

// 1. 全局设置
export const appSettings = sqliteTable('app_settings', {
  key: text('key').primaryKey(),
  valueJson: text('value_json').notNull(),
  updatedAt: integer('updated_at').notNull(),
});

// 2. 会话、登录限速与审计日志
export const adminSessions = sqliteTable('admin_sessions', {
  id: text('id').primaryKey(),
  tokenHash: text('token_hash').notNull().unique(),
  createdAt: integer('created_at').notNull(),
  expiresAt: integer('expires_at').notNull(),
  lastSeenAt: integer('last_seen_at').notNull(),
  ipPrefix: text('ip_prefix'),
  userAgent: text('user_agent'),
});

export const loginRateLimits = sqliteTable('login_rate_limits', {
  bucketKey: text('bucket_key').primaryKey(),
  failCount: integer('fail_count').notNull(),
  windowStartAt: integer('window_start_at').notNull(),
  lockedUntil: integer('locked_until'),
});

export const auditLogs = sqliteTable(
  'audit_logs',
  {
    id: text('id').primaryKey(),
    action: text('action').notNull(),
    actor: text('actor'),
    targetType: text('target_type'),
    targetId: text('target_id'),
    detailJson: text('detail_json'),
    createdAt: integer('created_at').notNull(),
  },
  (t) => [index('idx_audit_created').on(t.createdAt)],
);

// 3. 订阅源
export const subscriptions = sqliteTable('subscriptions', {
  id: text('id').primaryKey(),
  name: text('name').notNull(),
  urlEncrypted: text('url_encrypted').notNull(),
  enabled: integer('enabled').notNull().default(1),
  syncIntervalMin: integer('sync_interval_min').notNull().default(360),
  lastSyncAt: integer('last_sync_at'),
  lastSyncStatus: text('last_sync_status'),
  lastSyncError: text('last_sync_error'),
  lastContentHash: text('last_content_hash'),
  nodeCount: integer('node_count').notNull().default(0),
  createdAt: integer('created_at').notNull(),
  updatedAt: integer('updated_at').notNull(),
});

// 4. 节点
export const nodes = sqliteTable(
  'nodes',
  {
    id: text('id').primaryKey(),
    name: text('name').notNull(),
    host: text('host').notNull(),
    port: integer('port').notNull(),
    sni: text('sni'),
    endpointKey: text('endpoint_key').notNull(),
    identityKey: text('identity_key').notNull().unique(),
    transportFamily: text('transport_family').notNull(),
    protocolHint: text('protocol_hint'),
    probeCapability: text('probe_capability').notNull(),
    tagsJson: text('tags_json').notNull().default('[]'),
    groupName: text('group_name'),
    sourceType: text('source_type').notNull(),
    sourceStatus: text('source_status').notNull().default('active'),
    manualOverrideJson: text('manual_override_json'),
    enabled: integer('enabled').notNull().default(1),
    createdAt: integer('created_at').notNull(),
    updatedAt: integer('updated_at').notNull(),
    ipVersionOverride: text('ip_version_override').notNull().default('auto'),
    detectedIpProtocol: text('detected_ip_protocol').notNull().default('unknown'),
    ipProtocolSource: text('ip_protocol_source').notNull().default('unknown'),
    dnsResolvedIpv4Json: text('dns_resolved_ipv4_json').notNull().default('[]'),
    dnsResolvedIpv6Json: text('dns_resolved_ipv6_json').notNull().default('[]'),
    dnsCheckedAt: integer('dns_checked_at'),
    dnsTtlExpiresAt: integer('dns_ttl_expires_at'),
    dnsConflictWarning: text('dns_conflict_warning'),
    auxDiagnosticPortsJson: text('aux_diagnostic_ports_json').notNull().default('[]'),
  },
  (t) => [index('idx_nodes_endpoint').on(t.endpointKey)],
);

// 4b. 订阅与节点多对多归属表
export const subscriptionNodes = sqliteTable(
  'subscription_nodes',
  {
    subscriptionId: text('subscription_id')
      .notNull()
      .references(() => subscriptions.id, { onDelete: 'cascade' }),
    nodeId: text('node_id')
      .notNull()
      .references(() => nodes.id, { onDelete: 'cascade' }),
    sourceName: text('source_name'),
    lastSeenAt: integer('last_seen_at').notNull(),
    removedAt: integer('removed_at'),
  },
  (t) => [
    primaryKey({ columns: [t.subscriptionId, t.nodeId] }),
    index('idx_sub_nodes_node').on(t.nodeId),
  ],
);

// 5. 拨测供应商账号
export const providerAccounts = sqliteTable('provider_accounts', {
  id: text('id').primaryKey(),
  providerType: text('provider_type').notNull(),
  name: text('name').notNull(),
  enabled: integer('enabled').notNull().default(1),
  priority: integer('priority').notNull().default(100),
  credentialsEncrypted: text('credentials_encrypted'),
  configJson: text('config_json').notNull(),
  capabilitiesJson: text('capabilities_json').notNull(),
  dailyBudgetCredits: integer('daily_budget_credits'),
  usedTodayCredits: integer('used_today_credits').notNull().default(0),
  usedTodayDate: text('used_today_date'),
  pauseReason: text('pause_reason'),
  pausedUntil: integer('paused_until'),
  consecutiveApiErrors: integer('consecutive_api_errors').notNull().default(0),
  lastQuotaJson: text('last_quota_json'),
  lastQuotaSyncedAt: integer('last_quota_synced_at'),
  createdAt: integer('created_at').notNull(),
  updatedAt: integer('updated_at').notNull(),
});

// 5b. 自建轻量探针集群注册表
export const selfHostedAgents = sqliteTable('self_hosted_agents', {
  id: text('id').primaryKey(),
  providerAccountId: text('provider_account_id')
    .notNull()
    .references(() => providerAccounts.id, { onDelete: 'cascade' }),
  name: text('name').notNull(),
  baseUrl: text('base_url').notNull(),
  secretEncrypted: text('secret_encrypted').notNull(),
  country: text('country'),
  region: text('region'),
  isp: text('isp'),
  probeGroup: text('probe_group').notNull(),
  supportsIpv6: integer('supports_ipv6').notNull().default(0),
  supportsIcmp: integer('supports_icmp').notNull().default(1),
  supportsCustomSniTls: integer('supports_custom_sni_tls').notNull().default(1),
  enabled: integer('enabled').notNull().default(1),
  online: integer('online').notNull().default(1),
  lastHealthAt: integer('last_health_at'),
  createdAt: integer('created_at').notNull(),
  updatedAt: integer('updated_at').notNull(),
});

// 6. 第三方探针目录缓存
export const probeCatalogCache = sqliteTable('probe_catalog_cache', {
  id: text('id').primaryKey(),
  providerAccountId: text('provider_account_id')
    .notNull()
    .references(() => providerAccounts.id, { onDelete: 'cascade' }),
  probeCode: text('probe_code').notNull(),
  displayName: text('display_name').notNull(),
  country: text('country'),
  region: text('region'),
  isp: text('isp'),
  probeGroup: text('probe_group').notNull(),
  supportsIpv6: integer('supports_ipv6').notNull().default(0),
  online: integer('online').notNull().default(1),
  syncedAt: integer('synced_at').notNull(),
});

// 7. 检测计划
export const checkPlans = sqliteTable(
  'check_plans',
  {
    id: text('id').primaryKey(),
    name: text('name').notNull(),
    enabled: integer('enabled').notNull().default(1),
    targetSelectorJson: text('target_selector_json').notNull(),
    cronExpr: text('cron_expr').notNull(),
    visualScheduleJson: text('visual_schedule_json'),
    timezone: text('timezone').notNull().default('Asia/Shanghai'),
    checkStrategy: text('check_strategy').notNull().default('quota_saver'),
    enabledCheckTypesJson: text('enabled_check_types_json').notNull().default('["tcping"]'),
    stagesConfigJson: text('stages_config_json').notNull(),
    pollingConfigJson: text('polling_config_json').notNull(),
    thresholdsJson: text('thresholds_json').notNull(),
    overlapPolicy: text('overlap_policy').notNull().default('skip'),
    missedRunPolicy: text('missed_run_policy').notNull().default('coalesce_once'),
    notificationPolicyId: text('notification_policy_id'),
    nextRunAtUtc: integer('next_run_at_utc'),
    lastRunAtUtc: integer('last_run_at_utc'),
    createdAt: integer('created_at').notNull(),
    updatedAt: integer('updated_at').notNull(),
  },
  (t) => [index('idx_plans_due').on(t.enabled, t.nextRunAtUtc)],
);

// 8. 检测批次
export const checkBatches = sqliteTable(
  'check_batches',
  {
    id: text('id').primaryKey(),
    planId: text('plan_id').references(() => checkPlans.id, { onDelete: 'set null' }),
    triggerType: text('trigger_type').notNull(),
    mutateHysteresis: integer('mutate_hysteresis').notNull().default(1),
    sendNotifications: integer('send_notifications').notNull().default(1),
    scheduledForUtc: integer('scheduled_for_utc').notNull(),
    status: text('status').notNull(),
    currentStage: text('current_stage').notNull().default('primary'),
    ruleVersion: text('rule_version').notNull(),
    snapshotJson: text('snapshot_json').notNull(),
    totalTasks: integer('total_tasks').notNull().default(0),
    completedTasks: integer('completed_tasks').notNull().default(0),
    failedTasks: integer('failed_tasks').notNull().default(0),
    deadlineAt: integer('deadline_at').notNull(),
    startedAt: integer('started_at').notNull(),
    finishedAt: integer('finished_at'),
  },
  (t) => [
    unique().on(t.planId, t.scheduledForUtc),
    index('idx_batches_status').on(t.status, t.deadlineAt),
  ],
);

// 9. 检测子任务（高频表：严格仅建 2 个索引）
export const checkTasks = sqliteTable(
  'check_tasks',
  {
    id: text('id').primaryKey(),
    batchId: text('batch_id')
      .notNull()
      .references(() => checkBatches.id, { onDelete: 'cascade' }),
    providerAccountId: text('provider_account_id').notNull(),
    targetKey: text('target_key').notNull(),
    checkType: text('check_type').notNull(),
    phase: text('phase').notNull(),
    targetHost: text('target_host').notNull(),
    targetPort: integer('target_port'),
    targetSni: text('target_sni'),
    probeSelectionJson: text('probe_selection_json').notNull(),
    idempotencyKey: text('idempotency_key').notNull().unique(),
    externalTaskId: text('external_task_id'),
    stage: text('stage').notNull(),
    leaseOwner: text('lease_owner'),
    leaseExpiresAt: integer('lease_expires_at'),
    pollCount: integer('poll_count').notNull().default(0),
    nextPollAt: integer('next_poll_at'),
    deadlineAt: integer('deadline_at').notNull(),
    costUnits: integer('cost_units').notNull().default(0),
    errorCode: text('error_code'),
    errorMessage: text('error_message'),
    updatedAt: integer('updated_at').notNull(),
    targetIpVersion: integer('target_ip_version').notNull().default(4),
    resolvedTargetIp: text('resolved_target_ip'),
  },
  (t) => [
    index('idx_tasks_batch_stage').on(t.batchId, t.phase, t.stage),
    index('idx_tasks_poll_due').on(t.stage, t.nextPollAt),
  ],
);

// 10. 逐探针观测明细（高频表：严格仅建 2 个索引）
export const probeObservations = sqliteTable(
  'probe_observations',
  {
    id: text('id').primaryKey(),
    batchId: text('batch_id').notNull(),
    taskId: text('task_id').notNull(),
    targetKey: text('target_key').notNull(),
    providerAccountId: text('provider_account_id').notNull(),
    providerType: text('provider_type').notNull(),
    checkType: text('check_type').notNull(),
    probeCode: text('probe_code').notNull(),
    probeGroup: text('probe_group').notNull(),
    probeLabel: text('probe_label'),
    ipVersion: integer('ip_version'),
    resolvedIp: text('resolved_ip'),
    connectedIpKnown: integer('connected_ip_known').notNull().default(1),
    success: integer('success').notNull(),
    lossPct: real('loss_pct'),
    rttMinMs: real('rtt_min_ms'),
    rttAvgMs: real('rtt_avg_ms'),
    rttMaxMs: real('rtt_max_ms'),
    tlsCertSubject: text('tls_cert_subject'),
    errorClass: text('error_class'),
    errorDetail: text('error_detail'),
    observedAt: integer('observed_at').notNull(),
  },
  (t) => [
    index('idx_obs_batch_target').on(t.batchId, t.targetKey),
    index('idx_obs_observed_at').on(t.observedAt),
  ],
);

// 11a. 节点×计划独立滞回状态表
export const nodePlanStates = sqliteTable(
  'node_plan_states',
  {
    nodeId: text('node_id')
      .notNull()
      .references(() => nodes.id, { onDelete: 'cascade' }),
    planId: text('plan_id')
      .notNull()
      .references(() => checkPlans.id, { onDelete: 'cascade' }),
    status: text('status').notNull(),
    rawCandidateStatus: text('raw_candidate_status'),
    consecutiveAbnormalRounds: integer('consecutive_abnormal_rounds').notNull().default(0),
    consecutiveHealthyRounds: integer('consecutive_healthy_rounds').notNull().default(0),
    lastBatchId: text('last_batch_id'),
    lastCheckedAt: integer('last_checked_at'),
    lastValidCheckAt: integer('last_valid_check_at'),
    lastStatusChangedAt: integer('last_status_changed_at'),
    ruleVersion: text('rule_version'),
    explanationText: text('explanation_text'),
    evidenceSummaryJson: text('evidence_summary_json'),
    gfwBlockScope: text('gfw_block_scope').notNull().default('none'),
    remediationHint: text('remediation_hint'),
  },
  (t) => [primaryKey({ columns: [t.nodeId, t.planId] })],
);

// 11b. 节点全局汇总当前态
export const nodeCurrentStates = sqliteTable('node_current_states', {
  nodeId: text('node_id')
    .primaryKey()
    .references(() => nodes.id, { onDelete: 'cascade' }),
  status: text('status').notNull(),
  sourcePlanId: text('source_plan_id'),
  lastBatchId: text('last_batch_id'),
  lastCheckedAt: integer('last_checked_at'),
  lastValidCheckAt: integer('last_valid_check_at'),
  lastStatusChangedAt: integer('last_status_changed_at'),
  ruleVersion: text('rule_version'),
  explanationText: text('explanation_text'),
  evidenceSummaryJson: text('evidence_summary_json'),
  gfwBlockScope: text('gfw_block_scope').notNull().default('none'),
  remediationHint: text('remediation_hint'),
});

// 12. 每轮节点汇总与日统计
export const nodeBatchSummaries = sqliteTable(
  'node_batch_summaries',
  {
    id: text('id').primaryKey(),
    batchId: text('batch_id').notNull(),
    planId: text('plan_id'),
    nodeId: text('node_id').notNull(),
    status: text('status').notNull(),
    ruleVersion: text('rule_version').notNull(),
    cnTcpSuccessRate: real('cn_tcp_success_rate'),
    overseasTcpSuccessRate: real('overseas_tcp_success_rate'),
    avgRttMs: real('avg_rtt_ms'),
    explanationText: text('explanation_text'),
    evidenceSummaryJson: text('evidence_summary_json'),
    createdAt: integer('created_at').notNull(),
    gfwBlockScope: text('gfw_block_scope').notNull().default('none'),
    remediationHint: text('remediation_hint'),
  },
  (t) => [index('idx_nbs_node_time').on(t.nodeId, t.createdAt)],
);

export const nodeDailyStats = sqliteTable(
  'node_daily_stats',
  {
    nodeId: text('node_id').notNull(),
    statDate: text('stat_date').notNull(),
    totalChecks: integer('total_checks').notNull(),
    healthyChecks: integer('healthy_checks').notNull(),
    abnormalChecks: integer('abnormal_checks').notNull(),
    indeterminateChecks: integer('indeterminate_checks').notNull(),
    avgRttMs: real('avg_rtt_ms'),
  },
  (t) => [primaryKey({ columns: [t.nodeId, t.statDate] })],
);

// 13. 通知渠道、策略、事务 Outbox 与发送日志
export const notificationChannels = sqliteTable('notification_channels', {
  id: text('id').primaryKey(),
  name: text('name').notNull(),
  channelType: text('channel_type').notNull(),
  enabled: integer('enabled').notNull().default(1),
  configEncrypted: text('config_encrypted').notNull(),
  createdAt: integer('created_at').notNull(),
  updatedAt: integer('updated_at').notNull(),
});

export const notificationPolicies = sqliteTable('notification_policies', {
  id: text('id').primaryKey(),
  name: text('name').notNull(),
  channelIdsJson: text('channel_ids_json').notNull(),
  contentMode: text('content_mode').notNull(),
  aggregationMode: text('aggregation_mode').notNull(),
  triggerMode: text('trigger_mode').notNull(),
  cooldownMin: integer('cooldown_min').notNull().default(60),
  repeatIntervalHr: integer('repeat_interval_hr').notNull().default(0),
  quietHoursJson: text('quiet_hours_json'),
  systemAlertsEnabled: integer('system_alerts_enabled').notNull().default(1),
  createdAt: integer('created_at').notNull(),
  updatedAt: integer('updated_at').notNull(),
});

export const outboxEvents = sqliteTable(
  'outbox_events',
  {
    id: text('id').primaryKey(),
    eventType: text('event_type').notNull(),
    dedupKey: text('dedup_key').notNull().unique(),
    payloadJson: text('payload_json').notNull(),
    delaySec: integer('delay_sec').notNull().default(0),
    status: text('status').notNull().default('pending'),
    attempts: integer('attempts').notNull().default(0),
    createdAt: integer('created_at').notNull(),
    dispatchedAt: integer('dispatched_at'),
  },
  (t) => [index('idx_outbox_pending').on(t.status, t.createdAt)],
);

export const notificationLogs = sqliteTable(
  'notification_logs',
  {
    id: text('id').primaryKey(),
    batchId: text('batch_id'),
    planId: text('plan_id'),
    nodeId: text('node_id'),
    channelId: text('channel_id').notNull(),
    alertType: text('alert_type').notNull(),
    status: text('status').notNull(),
    attempts: integer('attempts').notNull().default(1),
    errorMessage: text('error_message'),
    sentAt: integer('sent_at').notNull(),
  },
  (t) => [index('idx_nlog_sent').on(t.sentAt)],
);

// 14. 死信记录表
export const dlqMessages = sqliteTable(
  'dlq_messages',
  {
    id: text('id').primaryKey(),
    messageType: text('message_type').notNull(),
    batchId: text('batch_id'),
    payloadJson: text('payload_json').notNull(),
    errorSummary: text('error_summary'),
    status: text('status').notNull().default('pending'),
    receivedAt: integer('received_at').notNull(),
    handledAt: integer('handled_at'),
  },
  (t) => [index('idx_dlq_status').on(t.status, t.receivedAt)],
);
