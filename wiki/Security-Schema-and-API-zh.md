# 安全架构、23 表 D1 Schema 与 REST API 完整参考

[Wiki 首页](./Home.md) | [English](./Security-Schema-and-API.md)

---

## 1. 访问保护、加密存储与安全架构

- **慢哈希验密与防爆破**：首次使用 `INIT_ADMIN_PASSWORD` 登录；修改密码后采用 WebCrypto 原生 `PBKDF2-SHA256`（16 字节随机盐 + **100,000 次迭代** + 恒定时间比对）。D1 `login_rate_limits` 实现滑动窗口限流（单 IP 15 分钟内失败 5 次自动锁定 15 分钟）。
- **会话安全与 CSRF 防护**：签发 256-bit 随机 `nc_session` Cookie（`HttpOnly; Secure; SameSite=Lax`，7 天有效期），数据库仅存 `SHA-256` 哈希；改密立即清空全部历史会话。除 `/api/v1/system/cron-webhook` 外，所有写操作（`POST/PUT/PATCH/DELETE`）强制校验 `X-NC-CSRF: 1` 与同源 `Origin`。
- **静态敏感字段认证加密**：供应商密钥、自建探针 HMAC 密钥、订阅 URL、通知渠道配置统一采用 `APP_MASTER_KEY` + **AES-256-GCM** + 96-bit 随机 IV + `v1:` 版本前缀 + **记录级 AAD（`<table>:<id>:<column>`）**加密存储，防跨行密文替换；接口永不回传明文（仅返掩码），配置备份导出自动排除全部密钥。
- **Cloudflare Access JWT 集成**：严格读取签名头 `Cf-Access-Jwt-Assertion` 并拉取 `https://<teamDomain>/cdn-cgi/access/certs` JWKS（缓存 10 分钟）执行 RS256 验签，校验 `aud` / `iss` / `exp` / `nbf` 与可选邮箱白名单，**绝不轻信可伪造的明文头**；支持 `off`、`dual_layer` 与 `sso_bypass`。
- **全链路 SSRF 与日志脱敏**：拦截非 HTTP(S) 协议、URL 内嵌凭据、`localhost`/`.local`/`.internal`/`metadata.google.internal`、纯数字 IP、私网/环回/链路本地/CGNAT IPv4、IPv6 ULA/链路本地/IPv4 映射 IPv6（`::ffff:127.0.0.1`）以及重定向跳转目标；结构化 JSON 日志统一过滤 `Authorization`、各类 `token`/`secret`/`api_key`、Telegram `/bot<id>:<token>` 与敏感查询参数。

---

## 2. 数据库 Schema 概览（23 张 D1 表）

完整建表脚本见 [`migrations/0001_init.sql`](../migrations/0001_init.sql)，Drizzle 映射见 [`apps/worker/src/db/schema.ts`](../apps/worker/src/db/schema.ts)：

| 业务域 | 包含数据表 | 关键约束与保留策略 |
| --- | --- | --- |
| **系统与安全 (4)** | `app_settings`、`admin_sessions`、`login_rate_limits`、`audit_logs` | 过期会话/限流记录每日清理；审计日志保留 90 天 |
| **节点与订阅 (3)** | `subscriptions`、`nodes`、`subscription_nodes` | `nodes.identity_key` 唯一约束；`endpoint_key` 索引复用 TCPing；多对多订阅归属 |
| **拨测供应商 (3)** | `provider_accounts`、`self_hosted_agents`、`probe_catalog_cache` | 记录日预算/熔断态；单台自建 Agent 独立加密密钥 |
| **调度与执行 (4)** | `check_plans`、`check_batches`、`check_tasks`、`probe_observations` | `UNIQUE(plan_id, scheduled_for_utc)`；`idempotency_key` 唯一；高频两表索引严格 **≤ 2**，观测明细默认保留 14 天 |
| **状态与统计 (4)** | `node_plan_states`、`node_current_states`、`node_batch_summaries`、`node_daily_stats` | 当前态/计划态永久保留；轮次汇总 90 天；日统计 365 天 |
| **通知与可靠性 (5)** | `notification_channels`、`notification_policies`、`outbox_events`、`notification_logs`、`dlq_messages` | 事务 Outbox（`dedup_key` 唯一）；已处理 Outbox/DLQ 保留 7 天；通知日志 90 天 |

---

## 3. REST API 完整参考（`/api/v1/*`）

所有接口均返回统一 JSON 信封：`{ "ok": true, "data": ... }` 或 `{ "ok": false, "error": { "code": "...", "message": "...", "details"?: ... } }`。
除 `/api/v1/system/cron-webhook` 外，所有变更接口（`POST` / `PUT` / `PATCH` / `DELETE`）均要求携带请求头 **`X-NC-CSRF: 1`** 与同源 `Origin`；受保护接口要求有效的 `nc_session` Cookie（及启用时的 Cloudflare Access JWT）。

| 分组 | 方法与路径 | 鉴权 | 说明 |
| --- | --- | --- | --- |
| **系统** | `GET /api/v1/health` | 公开 | 服务健康检查（`{ status: "ok", service: "nodecheck", ts }`） |
| | `POST /api/v1/system/tick` | 管理员 | 手动执行一轮分钟级调度循环 |
| | `POST /api/v1/system/cron-webhook` | `X-Cron-Secret` | 外部 Cron 替代触发入口（校验 `CRON_SECRET`） |
| **认证** | `POST /api/v1/auth/login` | 公开 | 校验密码（带 IP 限速），签发 `nc_session` Cookie |
| | `POST /api/v1/auth/logout` | 公开 | 注销当前会话并清除 Cookie |
| | `GET /api/v1/auth/me` | 公开 | 查询登录态与 Cloudflare Access 状态 |
| | `POST /api/v1/auth/password` | 管理员 | 修改密码（PBKDF2-100k）并立即吊销全部会话 |
| **总览** | `GET /api/v1/dashboard/summary` | 管理员 | 6 态计数、异常节点列表、探针健康/预算、近期批次、待处理死信与实时配额预估 |
| **节点** | `GET /api/v1/nodes` | 管理员 | 查询节点及当前状态（支持 `?status=&group=&q=`） |
| | `POST /api/v1/nodes` | 管理员 | 新增单节点（重复 `identity_key` 返回 `409`） |
| | `POST /api/v1/nodes/import` | 管理员 | 批量导入浏览器预解析的 `endpoints[]`（或 `rawText` ≤ 512 KB） |
| | `PATCH /api/v1/nodes/:id` | 管理员 | 更新节点元数据（自动记录 `manual_override_json`） |
| | `DELETE /api/v1/nodes/:id` | 管理员 | 删除节点并级联清理状态 |
| | `GET /api/v1/nodes/:id/history` | 管理员 | 查询当前证据链、最近观测明细与近 30 轮趋势 |
| | `POST /api/v1/nodes/:id/check-now` | 管理员 | 单节点即时诊断（支持 `mutateHysteresis` / `sendNotifications` / `runInline`） |
| **订阅源** | `GET /api/v1/subscriptions` | 管理员 | 列出订阅源（返回脱敏地址与同步状态） |
| | `POST /api/v1/subscriptions` | 管理员 | 新增远程订阅源（SSRF 校验 + AES-GCM 加密存储） |
| | `PATCH /api/v1/subscriptions/:id` | 管理员 | 修改订阅名称、地址、同步周期或启停 |
| | `DELETE /api/v1/subscriptions/:id` | 管理员 | 删除订阅源 |
| | `POST /api/v1/subscriptions/:id/sync` | 管理员 | 立即执行流式同步（512 KB 上限、SHA-256 短路） |
| **检测计划** | `GET /api/v1/plans` | 管理员 | 列出全部检测计划 |
| | `POST /api/v1/plans/preview-cron` | 管理员 | 按 IANA 时区预览未来 `count` 次触发时间 |
| | `POST /api/v1/plans` | 管理员 | 创建多阶段检测计划 |
| | `PATCH /api/v1/plans/:id` | 管理员 | 修改计划周期、阶段配置、轮询参数或判定阈值 |
| | `DELETE /api/v1/plans/:id` | 管理员 | 删除检测计划 |
| | `POST /api/v1/plans/:id/run-now` | 管理员 | 立即手动执行一次计划批次 |
| **批次与死信** | `GET /api/v1/batches` | 管理员 | 查询最近批次列表（`?limit=30`，上限 100） |
| | `GET /api/v1/batches/:id` | 管理员 | 查询批次详情、子任务、节点判定汇总与逐探针观测明细 |
| | `GET /api/v1/dlq` | 管理员 | 查看死信队列记录 |
| | `POST /api/v1/dlq/:id/replay` | 管理员 | 安全重放（仅允许 `queue_notify` 与未结案的 `finalize`；submit/poll 返回 `409`） |
| | `POST /api/v1/dlq/:id/dismiss` | 管理员 | 标记死信记录为已丢弃 |
| **拨测供应商** | `GET /api/v1/providers` | 管理员 | 列出供应商账号（掩码凭据、日消耗与最近余量） |
| | `POST /api/v1/providers` | 管理员 | 创建供应商（`globalping` / `self_hosted` / `bt_probe` / `tcptest`） |
| | `PATCH /api/v1/providers/:id` | 管理员 | 更新供应商配置、凭据或日预算 |
| | `DELETE /api/v1/providers/:id` | 管理员 | 删除供应商账号 |
| | `POST /api/v1/providers/:id/resume` | 管理员 | 手动解除暂停状态并清零连续错误计数 |
| | `POST /api/v1/providers/:id/test` | 管理员 | 测试连通性并刷新上游额度快照 |
| | `POST /api/v1/providers/:id/sync-probes` | 管理员 | 同步代表性探针目录至 `probe_catalog_cache` |
| | `GET /api/v1/providers/:id/probes` | 管理员 | 查看已缓存的探针目录 |
| | `GET/POST/DELETE /api/v1/providers/:id/agents[/:agentId]` | 管理员 | 管理自建 Go `probe-agent` 集群节点 |
| **通知** | `GET/POST/DELETE /api/v1/notifications/channels[/:id]` | 管理员 | 管理 AES-256-GCM 加密通知渠道 |
| | `POST /api/v1/notifications/channels/:id/test` | 管理员 | 发送渠道连通性测试消息 |
| | `GET/POST/DELETE /api/v1/notifications/policies[/:id]` | 管理员 | 管理三维通知策略 |
| | `GET /api/v1/notifications/logs` | 管理员 | 查看最近发送/失败/抑制日志 |
| **设置与备份** | `GET /api/v1/settings` | 管理员 | 获取 `runtime`、`costModel`、`cfAccess` 及零成本推荐预设 |
| | `PATCH /api/v1/settings` | 管理员 | 更新运行时默认值、成本模型或 Cloudflare Access 配置 |
| | `POST /api/v1/settings/cost-estimate` | 管理员 | 实时核算双维度成本与配额占用 |
| | `GET /api/v1/settings/backup/export` | 管理员 | 导出脱敏 JSON 配置备份（不包含任何密钥凭据） |
| | `POST /api/v1/settings/backup/import` | 管理员 | 校验并恢复 `runtime` / `cost_model` / `cf_access` 系统配置 |

---

## 4. Cloudflare 绑定与 Secrets 参考

| 名称 | 类型 | 是否必填 | 用途说明 |
| --- | --- | --- | --- |
| `DB` | D1 绑定 | **是** | 23 表核心 SQLite 数据库（`nodecheck-db`） |
| `CHECK_QUEUE` | Queue 绑定 | **是** | 异步拨测主队列（`nodecheck-check-queue`，死信队列 `nodecheck-dlq`） |
| `ASSETS` | Static Assets | **是** | 托管 `apps/web/dist` 前端静态资源（`run_worker_first: ["/api/*"]`） |
| `APP_MASTER_KEY` | Worker Secret | **是** | 32 字节 Base64 主加密密钥（AES-256-GCM） |
| `INIT_ADMIN_PASSWORD` | Worker Secret | **是** | 首次登录引导密码（在设置页改密后自动失效） |
| `CRON_SECRET` | Worker Secret | 可选 | 启用外部定时触发接口 `POST /api/v1/system/cron-webhook`（`X-Cron-Secret`） |
| `ARCHIVE_BUCKET` | R2 绑定 | 可选 | 在 UTC 03:00 清理前将过期观测导出归档至 `observations/<date>-<ts>.json` |
| `SEND_EMAIL` | Email 绑定 | 可选 | 启用 Cloudflare 原生邮件通知渠道（`email_cf`） |
