# 系统架构、Cloudflare Free 限额与成本计算器

[Wiki 首页](./Home.md) | [English](./Architecture-and-Free-Tier.md)

---

## 1. 核心设计边界与反目标

| 维度 | 明确边界 |
| --- | --- |
| **端点连通性监测，而非代理协议测速** | 不运行 `sing-box` / `Mihomo` 内核、不验证代理认证与吞吐速度；UDP 传输协议（`hysteria2` / `tuic` / `wireguard`）明确标记为 `udp_unsupported`（**暂不支持**）。 |
| **严谨的跨境诊断措辞** | 不武断输出“确认被 GFW 封锁”；仅在满足“海外 TCP 正常 + 大陆 ≥ 2 家运营商失败 + 对应国内对照目标正常”时输出 `suspected_cross_border_restricted`（**疑似跨境访问受限**）并附完整证据链。 |
| **单实例自部署定位** | 面向个人或小团队管理员（单管理员密码 + 可选 Cloudflare Access 双层/SSO），不做多租户 SaaS 计费体系。 |
| **杜绝重复扣费与历史篡改** | 按探针扣费且不支持幂等键的供应商在提交超时状态不明（`SUBMIT_TIMEOUT_UNCERTAIN`）时**严禁盲目重试**；已终态批次严格不可变，禁止将死信中的探测任务重放进旧批次。 |

---

## 2. 系统逻辑拓扑（方案 B 架构）

项目采用经过 Workers Free 定量测算选定的 **方案 B（单分钟级 Cron 调度 + 分片 Cloudflare Queues 延迟轮询 + 可选 ≥ 60s 省队列 Cron 模式）**，单 Worker 部署：

```mermaid
flowchart TD
    UI["管理台 SPA（React 19 + Tailwind 4）<br/>Cloudflare Workers Static Assets"] -->|"同域 HTTPS /api/v1/* + X-NC-CSRF: 1"| API["Hono + Zod REST API<br/>(apps/worker)"]
    API --> D1[("Cloudflare D1<br/>23 张业务表 · 克制索引")]
    API -->|"手动即时检测 / 测试通知"| Q["CHECK_QUEUE<br/>(nodecheck-check-queue)"]

    CRON["单 Cron Trigger (* * * * *)<br/>或外部 POST /api/v1/system/cron-webhook"] --> TICK["分钟级应用内调度器<br/>• 自动恢复到期预算/熔断与跨日清零<br/>• 扫描到期 IANA 时区检测计划<br/>• 派发事务 Outbox 至队列<br/>• 推进 queueSaverMode 轮询 (≤30)<br/>• 强制结算超时批次<br/>• 限量同步到期订阅 (≤2/分钟)<br/>• UTC 03:00 日统计/R2 归档/限量清理"]
    TICK --> D1
    TICK -->|"分片任务消息"| Q

    Q --> CONS["Queue Consumer (apps/worker)<br/>max_batch_size: 1 · max_retries: 3"]
    CONS -->|"submit / poll（并发 ≤ 4）"| ADAPTER["统一 ProbeProviderAdapter 适配层"]
    ADAPTER --> GP["Globalping 免费 API<br/>未认证 250/h · 免费 Token 500/h"]
    ADAPTER --> SH["自建 Go 探针集群 ($0)<br/>同步批量 ≤10 目标/HTTP POST"]
    ADAPTER --> BT["宝塔拨测 (t.bt.cn)<br/>大陆三网异步拨测 API"]
    ADAPTER --> TCPT["TCPTest (tcptest.cn)<br/>第二托管拨测源"]

    CONS -->|"未终态：delaySeconds 延迟重入"| Q
    CONS -->|"阶段终态 / 截止时间"| VERDICT["确定性 6 态判定引擎 (v1.0)<br/>(node, plan) 独立滞回 + 全局严重度汇总"]
    VERDICT --> D1
    VERDICT -->|"quota_saver 初筛失败 → 拉起 review + 分区对照"| Q
    VERDICT -->|"终态结算 → 三维通知策略过滤"| Q
    CONS -->|"queue_notify"| NOTIFY["9 渠道通知执行器<br/>TG / 飞书 / 企微 / PushPlus / 邮件 / Webhook / Apprise"]
    NOTIFY --> D1
    Q -->|"重试耗尽"| DLQ["CHECK_DLQ (nodecheck-dlq)<br/>落库 dlq_messages（旧批次不可变保护）"]
    TICK -.->|"可选 ARCHIVE_BUCKET"| R2[("Cloudflare R2<br/>过期观测 JSON 归档")]
```

---

## 3. Monorepo 目录结构

```text
nodecheck/
├── package.json                                # 根 workspace 脚本（test / typecheck / build / cf-typegen）
├── pnpm-workspace.yaml                         # pnpm workspace 定义（packages/*, apps/*）
├── tsconfig.base.json                          # 共享严格 TypeScript 编译配置
├── wrangler.jsonc                              # 单 Worker 绑定：D1、Queues、DLQ、Assets、Cron、Observability
├── migrations/
│   └── 0001_init.sql                           # 23 张核心表与克制索引完整迁移 SQL
├── img/                                        # README.md 与 README_zh.md 引用界面截图目录
├── wiki/                                       # 详尽 GitHub Wiki 文档页
├── packages/
│   ├── shared/                                 # @nodecheck/shared（前后端共享）
│   │   ├── src/types/domain.ts                 # 6 态枚举、严重度权重、Zod 契约与默认阈值
│   │   ├── src/parsers/                        # normalize.ts, uri.ts, clash-stream.ts, structured.ts, index.ts
│   │   ├── src/cost-calculator/index.ts        # estimateSystemCost() 与 ZERO_COST_RECOMMENDED_PRESET
│   │   └── test/                               # 2 个测试套件（解析器与成本计算器）
│   └── probe-agent/                            # 可选 $0 自建轻量探针（Go 1.24）
│       ├── main.go, auth.go, ssrf.go, prober.go, prober_test.go
│       └── Dockerfile                          # golang:1.24-alpine → alpine:3.21 极简静态镜像
└── apps/
    ├── worker/                                 # @nodecheck/worker（fetch + scheduled + queue 单入口）
    │   ├── src/
    │   │   ├── index.ts, env.ts
    │   │   ├── db/{schema.ts,client.ts}        # 与 0001_init.sql 对齐的 Drizzle ORM Schema
    │   │   ├── security/                       # crypto.ts、ssrf.ts、redact.ts、cf-access.ts
    │   │   ├── providers/                      # types.ts、registry.ts、globalping.ts、self-hosted.ts、bt-probe.ts、tcptest.ts
    │   │   ├── engine/{verdict.ts,rollup.ts}   # 确定性 6 态判定引擎 (v1.0) 与多计划全局汇总
    │   │   ├── scheduler/                      # cron.ts、tick.ts、maintenance.ts
    │   │   ├── queue/{consumer.ts,handlers.ts} # 分片提交/轮询/结算/通知与 DLQ 安全重放
    │   │   ├── subscriptions/sync.ts           # 512 KB 限流、SHA-256 短路、多订阅软移除
    │   │   ├── notifications/                  # policy.ts、channels.ts、wire.ts
    │   │   └── api/                            # app.ts + 10 组 REST 路由
    │   └── test/                               # 12 个 Vitest Miniflare 单元与集成测试套件
    └── web/                                    # @nodecheck/web（React 19 + Tailwind 4 单页控制台）
        ├── src/
        │   ├── App.tsx, lib/api.ts
        │   ├── components/                     # StatusBadge、ImportDrawer、NodeDetailDrawer、CronVisualEditor、CostCalculatorCard
        │   └── pages/                          # Login、Dashboard、Nodes、Plans、History、Notifications、Settings
        └── test/                               # 2 个 Vitest + Testing Library 前端交互测试
```

---

## 4. Workers Free 硬上限与架构防护

| Cloudflare 资源 | Workers Free 硬上限 | Workers Paid（\$5/月）参考 | NodeCheck 架构防护措施 |
| --- | --- | --- | --- |
| **Workers CPU 时间** | **10 ms / 次调用** | 5 分钟 | ① 手动粘贴/上传文件走**浏览器本地预解析**；② 服务端远程订阅采用零分配流式 Clash `proxies:` 提取器 + 512 KB 上限；③ 原生 WebCrypto C++ `PBKDF2-SHA256`（10 万次迭代）+ 登录限速 |
| **单次对外子请求** | **50 subrequests / 次** | 10,000 / 次 | 队列消息按 `chunkSize`（默认 `8`，上限 `15`）与有效对外子请求预算（≤ 30/片）分片；自建探针单次 HTTP POST 批量携带 ≤ 10 目标 |
| **同时对外连接数** | **6 / 次调用** | 6 / 次调用 | 适配器并发池严格限制上限为 **4** |
| **Cron Triggers** | **5 / 账号** | 1,000 / 账号 | 全局仅注册 **1 个** `* * * * *` Cron 驱动全部用户计划；另提供 `POST /api/v1/system/cron-webhook`（`X-Cron-Secret`）应对账号 5 Cron 已满场景 |
| **D1 每日写入行数** | **100,000 行 / 天**（含索引行） | 5,000 万行 / 月 | 高频表（`probe_observations`、`check_tasks`）严格限制辅助索引 **≤ 2 个**；同批同 `endpoint_key` 复用一次 TCPing；每日清理采用 `LIMIT 2000` 限量分批删 |
| **D1 存储空间** | 单库安全预警 500 MB（账号总 5 GB） | 5 GB 起 | 分层保留（明细默认 14 天 → 日统计 365 天）+ 可选 R2 归档 |
| **Queues 每日操作数** | **10,000 ops / 天**（1 消息 = 3 ops ≈ 3,333 消息/天） | 100 万 ops / 月包含 | 按分片打包任务而非单节点发消息；支持自定义 `pollIntervalSec`；开启 **`queueSaverMode`** 后可将 ≥ 60s 轮询退回 Cron 推进（轮询队列 ops 降为 0） |
| **Workers 日请求数** | 100,000 次 / 天 | 1,000 万 / 月包含 | 1,440 次 Cron + 分片消费 + 管理页请求，正常占用 < 5% |

---

## 5. 双维度简易成本与配额计算器

位于 `packages/shared/src/cost-calculator/index.ts` 的纯函数 `estimateSystemCost()` 同时驱动设置页模拟器与总览页配额仪表盘：

- **维度一：Cloudflare 每日配额占用**
  - **Queues 操作数**：`queuesOpsDay = ceil(totalMsgsDay) × 3`，其中单计划每轮消息数 = `chunks1 × (1 + (1 - queueSaverMode) × k1) + chunks2 × (1 + (1 - queueSaverMode) × k2) + 1 (finalize) + avgNotifyMsgs`（同步自建探针 `k = 0`）。
  - **D1 每日写入行数（含索引放大）**：`观测条数 × 3`（2 索引）`+ 任务数 × 12`（全生命周期 + 2 索引）`+ 节点汇总 × 8` `+ 清理写入开销`。
  - **Workers 每日请求数**：`1440 + queuesMsgsDay + avgUiReqDay`。
  - **D1 预估存储（MB）**：`日观测条数 × 保留天数 × 0.45 KB / 1024`。
- **维度二：探针源消耗与月费用**
  - **Globalping**：分别给出小时均摊 `tests/小时` 与单轮峰值，对比 `500/h`（免费 GitHub Token）或 `250/h`（免认证）限额。
  - **自建探针集群**：API 费用恒为 `¥0 / 月`，并估算每分钟连接数。
  - **宝塔拨测 / TCPTest**：按 `primary` + `β × review` 估算日/月消耗次数，扣除月免费额度后按用户填写单价核算月费用。
- **交通灯分级**：🟢 `< 60%` 安全 | 🟡 `60%–85%` 预警并给出具体调优建议 | 🔴 `> 85%` 提示超限风险或建议升级 Workers Paid（\$5/月）。
- **一键零成本推荐预设（`ZERO_COST_RECOMMENDED_PRESET`）**：Workers Free、每小时 1 轮（24 轮/天）、`quota_saver` 省额两阶段、`chunkSize = 10`、`pollIntervalSec = 15s`、`maxPollAttempts = 8`、明细保留 14 天、Globalping + 自建探针（`¥0/月`）。
