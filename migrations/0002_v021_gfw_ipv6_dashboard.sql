-- NodeCheck D1 Incremental Migration 0002 (V0.2.1: GFW Block Scope, IPv6 Protocol Detection, Dashboard Matrix)

-- 1. nodes 表：四层 IP 协议识别、DoH 缓存与可选辅助诊断端口
-- ip_version_override: 'auto' | 'ipv4' | 'ipv6' | 'dual'（用户人工覆盖，受 manual_override_json 保护）
ALTER TABLE nodes ADD COLUMN ip_version_override TEXT NOT NULL DEFAULT 'auto';
-- detected_ip_protocol: 'ipv4' | 'ipv6' | 'dual_stack' | 'unknown'
ALTER TABLE nodes ADD COLUMN detected_ip_protocol TEXT NOT NULL DEFAULT 'unknown';
-- ip_protocol_source: 'literal' | 'dns_a_only' | 'dns_aaaa_only' | 'dns_dual_stack' | 'heuristic_v6' | 'heuristic_v4' | 'manual_override' | 'unknown'
ALTER TABLE nodes ADD COLUMN ip_protocol_source TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE nodes ADD COLUMN dns_resolved_ipv4_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE nodes ADD COLUMN dns_resolved_ipv6_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE nodes ADD COLUMN dns_checked_at INTEGER;
ALTER TABLE nodes ADD COLUMN dns_ttl_expires_at INTEGER;
ALTER TABLE nodes ADD COLUMN dns_conflict_warning TEXT;
ALTER TABLE nodes ADD COLUMN aux_diagnostic_ports_json TEXT NOT NULL DEFAULT '[]';

-- 2. check_tasks 表：固化目标 IP 协议族与 DoH 解析后的字面 IP（不新增索引，保 D1 Free 写入）
-- target_ip_version: 4 | 6（并纳入 idempotency_key 计算）
ALTER TABLE check_tasks ADD COLUMN target_ip_version INTEGER NOT NULL DEFAULT 4;
-- resolved_target_ip: 执行提示，供 bt_probe 字面透传与 block_diagnose 同 IP 钉死；不改变 target_key 节点归属契约
ALTER TABLE check_tasks ADD COLUMN resolved_target_ip TEXT;

-- 3. 状态表与批次汇总表：被墙细分与修复建议冗余列
-- gfw_block_scope: 'none' | 'port_blocked' | 'ip_blocked' | 'indeterminate_icmp_disabled'
ALTER TABLE node_plan_states ADD COLUMN gfw_block_scope TEXT NOT NULL DEFAULT 'none';
ALTER TABLE node_plan_states ADD COLUMN remediation_hint TEXT;

ALTER TABLE node_current_states ADD COLUMN gfw_block_scope TEXT NOT NULL DEFAULT 'none';
ALTER TABLE node_current_states ADD COLUMN remediation_hint TEXT;

ALTER TABLE node_batch_summaries ADD COLUMN gfw_block_scope TEXT NOT NULL DEFAULT 'none';
ALTER TABLE node_batch_summaries ADD COLUMN remediation_hint TEXT;

-- 4. 历史状态平滑迁移：suspected_cross_border_restricted -> gfw_blocked
UPDATE node_plan_states SET status = 'gfw_blocked' WHERE status = 'suspected_cross_border_restricted';
UPDATE node_plan_states SET raw_candidate_status = 'gfw_blocked' WHERE raw_candidate_status = 'suspected_cross_border_restricted';
UPDATE node_current_states SET status = 'gfw_blocked' WHERE status = 'suspected_cross_border_restricted';
UPDATE node_batch_summaries SET status = 'gfw_blocked' WHERE status = 'suspected_cross_border_restricted';

-- 5. 存量字面 IP 节点立即回填（零网络开销；域名节点交由后台 DoH 惰性刷新）
UPDATE nodes SET detected_ip_protocol = 'ipv6', ip_protocol_source = 'literal'
  WHERE host LIKE '%:%' AND detected_ip_protocol = 'unknown';
UPDATE nodes SET detected_ip_protocol = 'ipv4', ip_protocol_source = 'literal'
  WHERE host NOT LIKE '%:%' AND host GLOB '[0-9]*.[0-9]*.[0-9]*.[0-9]*' AND host NOT GLOB '*[^0-9.]*'
    AND detected_ip_protocol = 'unknown';
