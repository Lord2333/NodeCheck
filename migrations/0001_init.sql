-- NodeCheck D1 Initial Schema (23 tables, Spec Section 5.1)

-- 1. 全局设置
CREATE TABLE app_settings (
  key TEXT PRIMARY KEY,
  value_json TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

-- 2. 会话、登录限速与审计日志
CREATE TABLE admin_sessions (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  ip_prefix TEXT,
  user_agent TEXT
);

CREATE TABLE login_rate_limits (
  bucket_key TEXT PRIMARY KEY,
  fail_count INTEGER NOT NULL,
  window_start_at INTEGER NOT NULL,
  locked_until INTEGER
);

CREATE TABLE audit_logs (
  id TEXT PRIMARY KEY,
  action TEXT NOT NULL,
  actor TEXT,
  target_type TEXT,
  target_id TEXT,
  detail_json TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_audit_created ON audit_logs(created_at);

-- 3. 订阅源（URL 加密存储，不存原始订阅正文）
CREATE TABLE subscriptions (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  url_encrypted TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  sync_interval_min INTEGER NOT NULL DEFAULT 360,
  last_sync_at INTEGER,
  last_sync_status TEXT,
  last_sync_error TEXT,
  last_content_hash TEXT,
  node_count INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

-- 4. 节点（全局按 identity_key 去重，严格剥离代理凭据）
CREATE TABLE nodes (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  host TEXT NOT NULL,
  port INTEGER NOT NULL,
  sni TEXT,
  endpoint_key TEXT NOT NULL,
  identity_key TEXT NOT NULL UNIQUE,
  transport_family TEXT NOT NULL,
  protocol_hint TEXT,
  probe_capability TEXT NOT NULL,
  tags_json TEXT NOT NULL DEFAULT '[]',
  group_name TEXT,
  source_type TEXT NOT NULL,
  source_status TEXT NOT NULL DEFAULT 'active',
  manual_override_json TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX idx_nodes_endpoint ON nodes(endpoint_key);

-- 4b. 订阅与节点多对多归属表
CREATE TABLE subscription_nodes (
  subscription_id TEXT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  source_name TEXT,
  last_seen_at INTEGER NOT NULL,
  removed_at INTEGER,
  PRIMARY KEY (subscription_id, node_id)
);
CREATE INDEX idx_sub_nodes_node ON subscription_nodes(node_id);

-- 5. 拨测供应商账号（含暂停状态与预算隔离）
CREATE TABLE provider_accounts (
  id TEXT PRIMARY KEY,
  provider_type TEXT NOT NULL,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  priority INTEGER NOT NULL DEFAULT 100,
  credentials_encrypted TEXT,
  config_json TEXT NOT NULL,
  capabilities_json TEXT NOT NULL,
  daily_budget_credits INTEGER,
  used_today_credits INTEGER NOT NULL DEFAULT 0,
  used_today_date TEXT,
  pause_reason TEXT,
  paused_until INTEGER,
  consecutive_api_errors INTEGER NOT NULL DEFAULT 0,
  last_quota_json TEXT,
  last_quota_synced_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

-- 5b. 自建轻量探针集群注册表
CREATE TABLE self_hosted_agents (
  id TEXT PRIMARY KEY,
  provider_account_id TEXT NOT NULL REFERENCES provider_accounts(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  base_url TEXT NOT NULL,
  secret_encrypted TEXT NOT NULL,
  country TEXT,
  region TEXT,
  isp TEXT,
  probe_group TEXT NOT NULL,
  supports_ipv6 INTEGER NOT NULL DEFAULT 0,
  supports_icmp INTEGER NOT NULL DEFAULT 1,
  supports_custom_sni_tls INTEGER NOT NULL DEFAULT 1,
  enabled INTEGER NOT NULL DEFAULT 1,
  online INTEGER NOT NULL DEFAULT 1,
  last_health_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

-- 6. 第三方探针目录缓存
CREATE TABLE probe_catalog_cache (
  id TEXT PRIMARY KEY,
  provider_account_id TEXT NOT NULL REFERENCES provider_accounts(id) ON DELETE CASCADE,
  probe_code TEXT NOT NULL,
  display_name TEXT NOT NULL,
  country TEXT,
  region TEXT,
  isp TEXT,
  probe_group TEXT NOT NULL,
  supports_ipv6 INTEGER NOT NULL DEFAULT 0,
  online INTEGER NOT NULL DEFAULT 1,
  synced_at INTEGER NOT NULL
);

-- 7. 检测计划
CREATE TABLE check_plans (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  target_selector_json TEXT NOT NULL,
  cron_expr TEXT NOT NULL,
  visual_schedule_json TEXT,
  timezone TEXT NOT NULL DEFAULT 'Asia/Shanghai',
  check_strategy TEXT NOT NULL DEFAULT 'quota_saver',
  enabled_check_types_json TEXT NOT NULL DEFAULT '["tcping"]',
  stages_config_json TEXT NOT NULL,
  polling_config_json TEXT NOT NULL,
  thresholds_json TEXT NOT NULL,
  overlap_policy TEXT NOT NULL DEFAULT 'skip',
  missed_run_policy TEXT NOT NULL DEFAULT 'coalesce_once',
  notification_policy_id TEXT,
  next_run_at_utc INTEGER,
  last_run_at_utc INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX idx_plans_due ON check_plans(enabled, next_run_at_utc);

-- 8. 检测批次
CREATE TABLE check_batches (
  id TEXT PRIMARY KEY,
  plan_id TEXT REFERENCES check_plans(id) ON DELETE SET NULL,
  trigger_type TEXT NOT NULL,
  mutate_hysteresis INTEGER NOT NULL DEFAULT 1,
  send_notifications INTEGER NOT NULL DEFAULT 1,
  scheduled_for_utc INTEGER NOT NULL,
  status TEXT NOT NULL,
  current_stage TEXT NOT NULL DEFAULT 'primary',
  rule_version TEXT NOT NULL,
  snapshot_json TEXT NOT NULL,
  total_tasks INTEGER NOT NULL DEFAULT 0,
  completed_tasks INTEGER NOT NULL DEFAULT 0,
  failed_tasks INTEGER NOT NULL DEFAULT 0,
  deadline_at INTEGER NOT NULL,
  started_at INTEGER NOT NULL,
  finished_at INTEGER,
  UNIQUE(plan_id, scheduled_for_utc)
);
CREATE INDEX idx_batches_status ON check_batches(status, deadline_at);

-- 9. 检测子任务（高频表：严格仅建 2 个索引）
CREATE TABLE check_tasks (
  id TEXT PRIMARY KEY,
  batch_id TEXT NOT NULL REFERENCES check_batches(id) ON DELETE CASCADE,
  provider_account_id TEXT NOT NULL,
  target_key TEXT NOT NULL,
  check_type TEXT NOT NULL,
  phase TEXT NOT NULL,
  target_host TEXT NOT NULL,
  target_port INTEGER,
  target_sni TEXT,
  probe_selection_json TEXT NOT NULL,
  idempotency_key TEXT NOT NULL UNIQUE,
  external_task_id TEXT,
  stage TEXT NOT NULL,
  lease_owner TEXT,
  lease_expires_at INTEGER,
  poll_count INTEGER NOT NULL DEFAULT 0,
  next_poll_at INTEGER,
  deadline_at INTEGER NOT NULL,
  cost_units INTEGER NOT NULL DEFAULT 0,
  error_code TEXT,
  error_message TEXT,
  updated_at INTEGER NOT NULL
);
CREATE INDEX idx_tasks_batch_stage ON check_tasks(batch_id, phase, stage);
CREATE INDEX idx_tasks_poll_due ON check_tasks(stage, next_poll_at);

-- 10. 逐探针观测明细（高频表：严格仅建 2 个索引）
CREATE TABLE probe_observations (
  id TEXT PRIMARY KEY,
  batch_id TEXT NOT NULL,
  task_id TEXT NOT NULL,
  target_key TEXT NOT NULL,
  provider_account_id TEXT NOT NULL,
  provider_type TEXT NOT NULL,
  check_type TEXT NOT NULL,
  probe_code TEXT NOT NULL,
  probe_group TEXT NOT NULL,
  probe_label TEXT,
  ip_version INTEGER,
  resolved_ip TEXT,
  connected_ip_known INTEGER NOT NULL DEFAULT 1,
  success INTEGER NOT NULL,
  loss_pct REAL,
  rtt_min_ms REAL,
  rtt_avg_ms REAL,
  rtt_max_ms REAL,
  tls_cert_subject TEXT,
  error_class TEXT,
  error_detail TEXT,
  observed_at INTEGER NOT NULL
);
CREATE INDEX idx_obs_batch_target ON probe_observations(batch_id, target_key);
CREATE INDEX idx_obs_observed_at ON probe_observations(observed_at);

-- 11a. 节点×计划独立滞回状态表
CREATE TABLE node_plan_states (
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  plan_id TEXT NOT NULL REFERENCES check_plans(id) ON DELETE CASCADE,
  status TEXT NOT NULL,
  raw_candidate_status TEXT,
  consecutive_abnormal_rounds INTEGER NOT NULL DEFAULT 0,
  consecutive_healthy_rounds INTEGER NOT NULL DEFAULT 0,
  last_batch_id TEXT,
  last_checked_at INTEGER,
  last_valid_check_at INTEGER,
  last_status_changed_at INTEGER,
  rule_version TEXT,
  explanation_text TEXT,
  evidence_summary_json TEXT,
  PRIMARY KEY (node_id, plan_id)
);

-- 11b. 节点全局汇总当前态
CREATE TABLE node_current_states (
  node_id TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
  status TEXT NOT NULL,
  source_plan_id TEXT,
  last_batch_id TEXT,
  last_checked_at INTEGER,
  last_valid_check_at INTEGER,
  last_status_changed_at INTEGER,
  rule_version TEXT,
  explanation_text TEXT,
  evidence_summary_json TEXT
);

-- 12. 每轮节点汇总与日统计
CREATE TABLE node_batch_summaries (
  id TEXT PRIMARY KEY,
  batch_id TEXT NOT NULL,
  plan_id TEXT,
  node_id TEXT NOT NULL,
  status TEXT NOT NULL,
  rule_version TEXT NOT NULL,
  cn_tcp_success_rate REAL,
  overseas_tcp_success_rate REAL,
  avg_rtt_ms REAL,
  explanation_text TEXT,
  evidence_summary_json TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_nbs_node_time ON node_batch_summaries(node_id, created_at);

CREATE TABLE node_daily_stats (
  node_id TEXT NOT NULL,
  stat_date TEXT NOT NULL,
  total_checks INTEGER NOT NULL,
  healthy_checks INTEGER NOT NULL,
  abnormal_checks INTEGER NOT NULL,
  indeterminate_checks INTEGER NOT NULL,
  avg_rtt_ms REAL,
  PRIMARY KEY (node_id, stat_date)
);

-- 13. 通知渠道、策略、事务 Outbox 与发送日志
CREATE TABLE notification_channels (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  channel_type TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  config_encrypted TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE notification_policies (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  channel_ids_json TEXT NOT NULL,
  content_mode TEXT NOT NULL,
  aggregation_mode TEXT NOT NULL,
  trigger_mode TEXT NOT NULL,
  cooldown_min INTEGER NOT NULL DEFAULT 60,
  repeat_interval_hr INTEGER NOT NULL DEFAULT 0,
  quiet_hours_json TEXT,
  system_alerts_enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE outbox_events (
  id TEXT PRIMARY KEY,
  event_type TEXT NOT NULL,
  dedup_key TEXT NOT NULL UNIQUE,
  payload_json TEXT NOT NULL,
  delay_sec INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  dispatched_at INTEGER
);
CREATE INDEX idx_outbox_pending ON outbox_events(status, created_at);

CREATE TABLE notification_logs (
  id TEXT PRIMARY KEY,
  batch_id TEXT,
  plan_id TEXT,
  node_id TEXT,
  channel_id TEXT NOT NULL,
  alert_type TEXT NOT NULL,
  status TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 1,
  error_message TEXT,
  sent_at INTEGER NOT NULL
);
CREATE INDEX idx_nlog_sent ON notification_logs(sent_at);

-- 14. 死信记录表
CREATE TABLE dlq_messages (
  id TEXT PRIMARY KEY,
  message_type TEXT NOT NULL,
  batch_id TEXT,
  payload_json TEXT NOT NULL,
  error_summary TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  received_at INTEGER NOT NULL,
  handled_at INTEGER
);
CREATE INDEX idx_dlq_status ON dlq_messages(status, received_at);
