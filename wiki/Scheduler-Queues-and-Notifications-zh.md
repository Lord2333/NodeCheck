# 应用内调度器、分片队列、死信安全重放与多维通知

[Wiki 首页](./Home.md) | [English](./Scheduler-Queues-and-Notifications.md)

---

## 1. 应用内调度器、分片 Queues 与维护清理

### 单分钟 Cron 循环（`apps/worker/src/scheduler/tick.ts`）

1. **自动恢复与跨日清零**：自动恢复到期的 `daily_budget` 与 `circuit_open` 供应商；UTC 跨日清零 `used_today_credits`。
2. **到期计划扫描**：基于 IANA 时区 5 段 Cron 扫描到期启用计划（`overlap_policy = 'skip'`、`missed_run_policy = 'coalesce_once'` 配合 `UNIQUE(plan_id, scheduled_for_utc)` 防止停机恢复或夏令时切换产生补发风暴）。
3. **事务 Outbox 派发**：派发最多 25 条 `outbox_events` 至 `CHECK_QUEUE`（支持 `delaySeconds`）。
4. **省队列轮询**：仅推进开启 `queueSaverMode = true` 且到期的轮询任务（单次上限 30 条，绝不抢占常规队列驱动批次）。
5. **超时强制结算**：对超过 `deadline_at` 的未结批次强制结案为 `partial_completed`。
6. **限量订阅同步**：每分钟最多同步 **2** 个到期远程订阅源，保护子请求上限。
7. **每日 UTC 03:00 维护**：先将昨日 `node_batch_summaries` 汇总入 `node_daily_stats`，若配置了 R2 `ARCHIVE_BUCKET` 则先导出过期观测 JSON 归档，随后按 `LIMIT 2000` 分批限量删除过期明细、批次、日志及过期会话/限流记录。

### 分片队列消费状态机（`apps/worker/src/queue/`）

- **`queue_submit_chunk`**：抢占 45s 租约 → 并发 ≤ 4 调用适配器 → 同步自建探针直接落库观测，异步探针按 `pollIntervalSec` 延迟投递 `queue_poll_chunk`。
- **`queue_poll_chunk`**：拉取结果落库（远早于宝塔 30 分钟过期）→ 未终态继续延迟重入直至达 `maxPollAttempts` 或截止时间 → 全部终态后条件原子触发 `queue_finalize_batch`。
- **`queue_finalize_batch`**：在 `quota_saver` 初筛失败时追加 `review` + 分区 `control` 任务；终态时运行判定引擎、更新 `node_plan_states`（仅 `mutate_hysteresis = 1`）与 `node_current_states`、写入 `node_batch_summaries` 并按三维策略投递 `queue_notify`。
- **`queue_notify`**：调用对应通知渠道适配器并落库 `notification_logs`。

### 手动检测语义与不可变批次 DLQ 重放

- **单节点即时诊断（`POST /api/v1/nodes/:id/check-now`）**：默认 `mutateHysteresis: false`、`sendNotifications: false`，支持 `runInline: true` 页面直出结果且不污染计划滞回计数。
- **计划手动执行（`POST /api/v1/plans/:id/run-now`）**：默认 `mutateHysteresis: true`、`sendNotifications: false`。
- **死信安全重放（`CHECK_DLQ` → `dlq_messages`）**：
  - `queue_notify`：支持一键安全重放补发通知。
  - `queue_finalize_batch`：仅当对应批次尚未终态时允许重放。
  - `queue_submit_chunk` / `queue_poll_chunk`：严格返回 HTTP `409 IMMUTABLE_BATCH` 禁止重放进旧批次，防止结果过期或重复扣费。

---

## 2. 多维通知引擎与 9 大内置渠道

策略将通知行为拆解为三个完全正交的维度：

| 维度 | 可选值 | 行为说明 |
| --- | --- | --- |
| **维度 1：推送内容（`contentMode`）** | `abnormal_only` \| `all_nodes` | 选择 `abnormal_only` 且本轮全部节点正常时自动静默（控制台明确提示） |
| **维度 2：聚合方式（`aggregationMode`）** | `batch_summary` \| `per_node` | 本轮合并为一条汇总消息，或按单节点逐条推送 |
| **维度 3：触发条件（`triggerMode`）** | `every_run` \| `state_change_only` \| `incident_and_recovery` | 控制每轮都推、仅状态变化推、或仅故障发生与恢复时推 |

### 抗噪保障

- **节点级精准冷却**：即便在 `batch_summary` 模式下，冷却时间（`cooldownMin`，默认 60 分钟）也严格按 `(channel_id, node_id)` 维度独立计算，确保已被告警过的旧故障节点绝不会屏蔽同批次中新挂掉的节点；恢复通知不受冷却限制。
- **跨午夜时区免打扰**：支持配置如 `Asia/Shanghai` 下 `23:00 → 08:00` 的免打扰时段，静默记录记入 `notification_logs`（`suppressed_quiet`）。
- **无法判断隔离**：`check_error_indeterminate` 与 `unsupported_protocol` 绝不触发节点故障告警。

### 内置 9 大通知渠道

| 渠道标识（`channel_type`） | 必填配置字段 | 内置特性 |
| --- | --- | --- |
| `telegram` | `botToken`, `chatId` | 超过 4,096 字符自动按行拆片发送，默认关闭链接预览 |
| `feishu` | `webhookUrl`，可选 `secret` | 支持飞书官方 HMAC-SHA256 时间戳加签 + SSRF/重定向拦截 |
| `wecom` | `webhookUrl` | 按 UTF-8 字节数精确 4,096 字节拆片 + SSRF/重定向拦截 |
| `pushplus` | `token`，可选 `topic` | 通过 `pushplus.plus/send` 发送 HTML 换行格式化消息 |
| `email_resend` | `apiKey`, `from`, `to` | 通过 Resend HTTPS API 发送邮件 |
| `email_brevo` | `apiKey`, `from`, `to` | 通过 Brevo v3 HTTPS API 发送邮件 |
| `email_cf` | `from`, `to`（需绑定 Worker `SEND_EMAIL`） | 原生 Cloudflare Email Service 发信 |
| `webhook` | `url`，可选 `method`、`headers`、`bodyTemplate` | 支持受限安全占位符 `{{title}}` / `{{body}}` / `{{alertType}}` / `{{timestamp}}` + SSRF 防护 |
| `apprise` | `url`, `urls`，可选 `tag` | 对接自部署 Apprise API，一键覆盖 90+ 长尾通知渠道 |
