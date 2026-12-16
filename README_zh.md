<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./img/logo-wordmark-white.png" />
  <source media="(prefers-color-scheme: light)" srcset="./img/logo-wordmark.png" />
  <img src="./img/logo-wordmark.png" alt="NodeCheck" width="360" />
</picture>

**零成本优先的 Cloudflare Workers 多地区节点端点监测与诊断平台**

[![Version](https://img.shields.io/badge/Version-V1.0.3-0EA5E9)](https://github.com/Lord2333/NodeCheck)
[![Cloudflare Workers](https://img.shields.io/badge/Cloudflare-Workers%20%2B%20D1%20%2B%20Queues-F38020?logo=cloudflare&logoColor=white)](https://developers.cloudflare.com/workers/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8%2B-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![Go Probe Agent](https://img.shields.io/badge/Go%20Probe%20Agent-1.24-00ADD8?logo=go&logoColor=white)](./packages/probe-agent)
[![License: MIT](https://img.shields.io/badge/License-MIT-10B981.svg)](./LICENSE)

[English](./README.md) | **简体中文** | [Wiki 详细文档](./wiki/Home.md)

</div>

---

<p align="center">
  <img src="./img/dashboard.png" alt="NodeCheck 系统总览面板" width="100%" />
</p>

**NodeCheck** 是一款面向个人与小团队自部署的多地区节点端点遥测与诊断平台，默认针对 **Cloudflare Workers Free（\$0/月）** 深度优化并支持无痛升级至 Paid。平台优先整合**零成本探针（Globalping + 可选 Go 自建探针集群）**与托管拨测 API（**宝塔拨测**、**TCPTest**），从海外与大陆三网进行分阶段探测，且**全程严格剥离代理凭据（UUID / 密码 / 私钥永不落盘、不上传）**。

---

## 核心特性

- **零成本优先与双维度成本计算器**：严格围绕 Workers Free 限额（10ms CPU、50 子请求、D1 10 万写/天、Queues 1 万 ops/天）设计，内置实时**双维度成本与配额计算器**及一键零成本推荐预设。
- **凭据零落盘导入**：`ss://`、`vmess://`、`vless://`、`trojan://`、Base64、Clash/Mihomo YAML、sing-box JSON 均在**浏览器本地预解析并剥离凭据**；远程订阅采用防 10ms 超限的流式 Clash 提取器与 AES-256-GCM 加密存储。
- **确定性 6 态判定引擎（`v1.0`）**：解耦 TCPing、ICMP Ping、DNS 与独立 SNI TLS，结合分区对照目标（`223.5.5.5` / `1.1.1.1`）与按 `(节点, 计划)` 独立滞回，精准区分 `正常`、`部分线路异常`（含 IPv4/IPv6 双栈）、`疑似跨境访问受限`、`端点连接失败`、`检测异常/无法判断` 与 `暂不支持`。
- **省额两阶段编排与自建 Go 探针**：默认先用轻量哨兵初筛，仅异常节点自动触发大陆三网复核；内置零依赖 Go `probe-agent`（< 15 MB 内存），支持 HMAC 防重放与兼容 REALITY 的独立 SNI TLS 握手。
- **9 大通知渠道与三维抗噪策略**：正交配置 **推送内容 × 聚合方式 × 触发条件**，支持节点级冷却与跨午夜免打扰，内置 Telegram、飞书（HMAC 加签）、企业微信、PushPlus、邮件（Resend / Brevo / Cloudflare）、Webhook 与 Apprise。
- **单实例纵深安全**：PBKDF2-SHA256（10 万次迭代）、单 IP 5 次失败锁定 15 分钟、HttpOnly 会话、CSRF 校验、AES-256-GCM + 记录级 AAD、全链路 SSRF/日志脱敏，以及可选 **Cloudflare Access JWT**（`off` / `dual_layer` / `sso_bypass`）。

> **能力边界说明**：NodeCheck 专注**端点连通性检测**（TCP/ICMP/DNS/SNI），不运行代理内核测速；UDP 协议（`hysteria2`、`tuic`、`wireguard`）自动标记为 `暂不支持`。

---

## 项目进展

<!-- 更新日志约定：仅「最新更新」保留详细要点；每次发布新版本时，将上一次的「最新更新」压缩为一句话移入下方「历史更新」。 -->

### 最新更新 — `V1.0.3`（2026-12-10）

- **内置系统更新检测与导航优化**：新增 Worker 服务端 GitHub 版本检查（优先 Releases API，自动回退 `main/package.json`，D1 缓存 6 小时）、`系统设置 → 安全与访问`「系统更新」卡片及左上角/侧边栏「新版本」红点提醒，并将二级菜单「IPv6 与诊断」更名为「网络与诊断」。
- **Cloudflare 一键部署与 AI 代部署提示词**：在 README 部署教程中新增官方 **Deploy to Cloudflare** 一键部署按钮（附 `cf` CLI Monorepo 配置说明）与可复制的 **AI 一键代部署提示词**，并同步更新 `cloudflare.config.ts` / `cf` CLI 命令行部署指南。
- **诊断操作与稳定性修复**：节点管理页批量操作栏新增「手动拨测」（`POST /api/v1/nodes/check-now`）、设置页新增宝塔拨测节点多选过滤，并修复节点详情抽屉证据刷新与自动同步问题。

### 历史更新

- **`V1.0.2`（2026-12-10）**：完成控制台 UI/UX 全面升级，包括固定侧边栏与顶部提示条、系统设置二级子菜单、检测计划页悬浮成本计算器弹窗、Telegram/飞书/企业微信/PushPlus 富文本推送支持，以及统一的品牌 Logo 与 Favicon。
- **`V1.0.1`（2026-12-09）**：完成 Globalping 与宝塔拨测（BtProbe）真实接口调试并正常运行，定稿项目官方 Logo 并修复若干页面显示问题。
- **`V1.0.0`（2026-12-08）**：完成 NodeCheck 全栈单 Worker 正式发布，涵盖 23 表 D1、分片 Queues、4 大探针适配器与 Go 自建探针、6 态判定引擎、9 渠道三维通知、双维度成本计算器及 Cloudflare Access JWT。
- **`V0.2.0`（2026-12-07）**：完成 Workers Free 优先的方案 B 架构设计与 Builder Check 审校修订（`V0.2.md`），并拆解为 4 阶段 / 14 项 TDD 实施计划。
- **`V0.1.0`（2026-12-06）**：确立 NodeCheck 无凭据端点监测定位、三类检测对象拆分、6 态判定体系与多渠道通知框架初稿（`V0.1.md`）。

---

## 界面预览

<table>
  <tr>
    <td align="center" width="50%">
      <img src="./img/nodes.png" alt="节点与订阅管理" /><br/>
      <sub><b>节点与订阅</b> — 无凭据端点目录与 6 态状态标识</sub>
    </td>
    <td align="center" width="50%">
      <img src="./img/import-drawer.png" alt="浏览器本地预解析导入" /><br/>
      <sub><b>本地无凭据导入</b> — 浏览器本地剥离凭据后再上传</sub>
    </td>
  </tr>
  <tr>
    <td align="center">
      <img src="./img/node-detail.png" alt="节点详情与证据链" /><br/>
      <sub><b>节点诊断证据链</b> — 多探针明细、规则 v1.0 与滞回趋势</sub>
    </td>
    <td align="center">
      <img src="./img/plans.png" alt="检测计划与 Cron 编辑器" /><br/>
      <sub><b>检测计划</b> — 可视化 5 段 Cron、IANA 时区与未来 5 次预览</sub>
    </td>
  </tr>
  <tr>
    <td align="center">
      <img src="./img/history.png" alt="检测历史与观测矩阵" /><br/>
      <sub><b>历史与死信队列</b> — 批次时间线、IPv4/IPv6 矩阵与安全重放</sub>
    </td>
    <td align="center">
      <img src="./img/notifications.png" alt="通知渠道与三维策略" /><br/>
      <sub><b>三维通知中心</b> — 9 大加密渠道、冷却控制与推送日志</sub>
    </td>
  </tr>
  <tr>
    <td align="center">
      <img src="./img/cost-calculator.png" alt="双维度成本计算器" /><br/>
      <sub><b>成本与配额计算器</b> — 实时核算 CF Free 配额与探针月耗</sub>
    </td>
    <td align="center">
      <img src="./img/settings-providers.png" alt="拨测源与安全设置" /><br/>
      <sub><b>拨测源与安全</b> — 探针账号、Go 探针集群与 Cloudflare Access</sub>
    </td>
  </tr>
</table>

---

## 架构速览

```mermaid
flowchart LR
    UI["React 19 控制台<br/>(Static Assets)"] --> API["Hono REST API<br/>(/api/v1/*)"]
    API --> D1[("Cloudflare D1<br/>(23 张表)")]
    CRON["分钟级 Cron (* * * * *)<br/>或 /system/cron-webhook"] --> D1
    CRON --> Q["Cloudflare Queues<br/>(分片提交 / 延迟轮询 / 通知)"]
    Q --> PROBES["统一探针适配层<br/>Globalping · Go 探针 · 宝塔 · TCPTest"]
    PROBES --> ENGINE["确定性 6 态判定引擎 (v1.0)<br/>+ 三维通知引擎"]
    ENGINE --> D1
    Q -.->|"重试耗尽"| DLQ["CHECK_DLQ → dlq_messages"]
```

| 层级 | 核心技术栈 |
| --- | --- |
| **云平台** | Cloudflare Workers (`nodejs_compat`)、Static Assets、D1、Queues、Cron Triggers、可选 R2 与 Email |
| **后端** | TypeScript 5.8+、Hono 4、Zod 4、Drizzle ORM、WebCrypto (`PBKDF2-SHA256` / `AES-256-GCM`) |
| **前端** | React 19、Vite 8、Tailwind CSS 4、`lucide-react` |
| **自建探针** | Go 1.24 零依赖单二进制 / Alpine Docker 镜像（`packages/probe-agent`） |

---

## 快速开始

### 方式一：Cloudflare 一键部署

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Lord2333/NodeCheck)

NodeCheck 基于 pnpm Monorepo 与 `cloudflare.config.ts`（`cf` CLI）构建。首次部署时，`cf deploy` 会**自动在你的账号下创建** D1 数据库（`nodecheck-db`）与 Queues 队列（`nodecheck-check-queue`、`nodecheck-dlq`）：

1. **在 Cloudflare 部署配置页修改构建与部署命令** *（Cloudflare 默认会在仓库根目录填充 `npx cf` 命令，而本仓库需指向 `@nodecheck/web` 工作区）*：
   - **Build command（构建命令）**：`pnpm build`
   - **Deploy command（部署命令）**：`pnpm --filter @nodecheck/web exec cf deploy --prebuilt`
2. **执行一次 D1 数据库迁移**：首次部署自动建库完成后，前往 **Cloudflare 控制台 → Storage & Databases → D1** 查看 `nodecheck-db` 的 Database ID（或在终端执行 `pnpm exec cf d1 list --name nodecheck-db`），将 [`./migrations`](./migrations) 下的 SQL 迁移导入（可在 D1 Console 直接执行，或运行 `pnpm exec cf d1 migrations apply <DATABASE_ID>`）。
3. **补全 2 个必需 Secret**：使用 `cf` 的仓库不会在部署配置页弹出密钥输入框，请进入 **Workers & Pages → 你的 Worker → Settings → Variables and Secrets**，选择类型 **Secret** 添加：
   - `APP_MASTER_KEY` — 32 字节随机 Base64 主密钥（可通过 `openssl rand -base64 32` 生成）
   - `INIT_ADMIN_PASSWORD` — 管理员初始登录密码（首次登录后建议修改）
   - *（可选）* `CRON_SECRET` — 仅当 Free 账号 5 个 Cron 已用完、需通过外部定时服务调用 `/api/v1/system/cron-webhook` 时填写。
4. 访问 `https://<你的Worker>.workers.dev`（或绑定自定义域名），确认 `GET /api/v1/health` 返回 `{"ok":true}` 即可登录使用。

### 方式二：让 AI 帮你部署

把下面这段话发给你的 AI（如 Claude Code、Codex、Cursor、Antigravity 等具备终端工具的 AI 助手），让它帮你完成部署：

> **提示**：如果你需要进行**二次开发**，请先 Fork 本仓库，并将下面提示词中的仓库链接 `https://github.com/Lord2333/NodeCheck` 替换成**你自己的仓库地址**。

```text
请帮我把 NodeCheck（https://github.com/Lord2333/NodeCheck）部署到我的 Cloudflare Workers 账号上。
（提示：如需二次开发，发送前请将上方仓库链接替换为自己的仓库地址。）

请按以下步骤执行：
1. 克隆上方指定的仓库，先检查 package.json、cloudflare.config.ts、apps/web/cloudflare.config.ts 以及 migrations/*.sql。
2. 检查本地环境是否满足 Node.js >= 22.18、pnpm >= 10，并执行 `pnpm exec cf auth whoami` 检查 Cloudflare CLI 登录状态；如未登录，请引导我执行 `pnpm exec cf auth login` 或配置 `CLOUDFLARE_API_TOKEN`（切勿在输出中打印任何密钥或 Token）。
3. 在修改配置或部署前，只向我确认 3 件事：(a) Worker 名称（默认 nodecheck）；(b) 绑定自定义域名还是先使用 *.workers.dev；(c) 我的 Cloudflare Free 账号 5 个 Cron Triggers 是否已用满（如已用满，请移除 cloudflare.config.ts 中的 `triggers.scheduled`，改配 `CRON_SECRET` 并告诉我如何通过外部定时服务每分钟调用 `POST /api/v1/system/cron-webhook`）。
4. 依次执行 `pnpm install --frozen-lockfile`、`pnpm build`、`pnpm run deploy`，由 `cf deploy` 自动创建并绑定 D1（`nodecheck-db`）和 Queues（`nodecheck-check-queue`、`nodecheck-dlq`）。
5. 通过 `pnpm exec cf d1 list --name nodecheck-db` 获取自动创建的 D1 Database ID，并执行 `pnpm exec cf d1 migrations apply <DATABASE_ID>` 完成远端建表与迁移。
6. 为我随机生成 32 字节 Base64 格式的 `APP_MASTER_KEY` 和高强度 `INIT_ADMIN_PASSWORD`（如需外部 Cron 则一并生成 `CRON_SECRET`），通过 `pnpm --filter @nodecheck/web exec cf deploy --prebuilt --secrets-file <临时文件>`（或 `cf workers secrets update`）安全上传后立即删除临时文件，绝不将密钥提交到 Git。
7. 请求 `GET https://<部署地址>/api/v1/health` 验证部署成功，最后汇总发给我控制台访问地址、初始管理员密码以及首次登录后的建议配置步骤。
```

### 方式三：手动命令行部署（`cf` CLI）

前置条件：**Node.js ≥ 22.18**、**pnpm ≥ 10**，并登录 **Cloudflare CLI（`cf`）**。

```bash
# 1. 安装依赖并登录 Cloudflare
pnpm install --frozen-lockfile
pnpm exec cf auth login

# 2. 构建并首次部署（自动创建 nodecheck-db 与 Queues 队列）
pnpm build
pnpm --filter @nodecheck/web exec cf deploy --prebuilt

# 3. 查询自动创建的 D1 Database ID 并执行远端迁移
pnpm exec cf d1 list --name nodecheck-db
pnpm exec cf d1 migrations apply <DATABASE_ID>

# 4. 一次性写入必需 Secrets（上传后立即删除临时文件）
cat <<EOF > /tmp/nodecheck.secrets.env
APP_MASTER_KEY=$(openssl rand -base64 32)
INIT_ADMIN_PASSWORD=ChangeMe-StrongPassword-123!
# CRON_SECRET=$(openssl rand -hex 24)   # 可选：外部 Cron Webhook 密钥
EOF
pnpm --filter @nodecheck/web exec cf deploy --prebuilt --secrets-file /tmp/nodecheck.secrets.env
rm -f /tmp/nodecheck.secrets.env

# 5. 检查健康状态
curl https://<你的域名>/api/v1/health
```

> **Free 账号 5 个 Cron 已用完？** 删除 [`cloudflare.config.ts`](./cloudflare.config.ts) 中的 `triggers.scheduled({ schedule: '* * * * *' })`，配置 `CRON_SECRET`，用任意外部免费定时服务每分钟携带 `X-Cron-Secret` 请求 `POST /api/v1/system/cron-webhook` 即可。

### 可选：部署 \$0 自建 Go 探针

```bash
cd packages/probe-agent && docker build -t nodecheck-probe-agent .
docker run -d --name nodecheck-agent --restart unless-stopped -p 127.0.0.1:8088:8088 \
  -e AGENT_SECRET="$(openssl rand -hex 24)" -e AGENT_CODE="sh-ct-01" -e AGENT_GROUP="cn_ct" \
  nodecheck-probe-agent
```

通过 Caddy / Nginx / Cloudflare Tunnel 暴露 HTTPS 后，在控制台 **设置 → 自建探针节点** 完成注册。

### 本地开发与测试

```bash
printf "INIT_ADMIN_PASSWORD=DevPassword123!\nAPP_MASTER_KEY=MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n" > apps/web/.dev.vars
pnpm --filter @nodecheck/web exec cf d1 migrations apply nodecheck-db --local --dir ../../migrations
pnpm dev

# 运行全量自动化测试（Vitest + Go）
pnpm test && (cd packages/probe-agent && go test -v ./...)
```

---

## 详细文档（GitHub Wiki）

完整的架构细节、计算公式、数据表结构与 API 文档已按 GitHub Wiki 格式拆分至 [`wiki/`](./wiki/Home.md)（可直接推送至仓库 Wiki）：

| Wiki 页面 | 涵盖内容 |
| --- | --- |
| [系统架构、Free 限额与成本计算器](./wiki/Architecture-and-Free-Tier-zh.md) | 设计边界、完整逻辑拓扑、Monorepo 目录树、Workers Free 限额防护与成本测算公式 |
| [拨测供应商与自建 Go 探针](./wiki/Providers-and-Go-Agent-zh.md) | 探针能力矩阵、`stages_config_json` 两阶段编排、Go `probe-agent` 协议与熔断/防重复扣费机制 |
| [6 态判定引擎与多格式导入](./wiki/Verdict-Engine-and-Import-zh.md) | `S0 → S5` 判定状态机、默认阈值、分区对照与双栈、防 10ms CPU 超限的流式 Clash 解析 |
| [调度队列、死信重放与多维通知](./wiki/Scheduler-Queues-and-Notifications-zh.md) | 分钟级 Cron 循环、分片 Queues、`queueSaverMode`、DLQ 安全重放、三维策略与 9 大渠道 |
| [安全架构、23 表结构与 REST API](./wiki/Security-Schema-and-API-zh.md) | 加密/SSRF/CF Access JWT 设计、23 表 D1 Schema 概览、完整 `/api/v1/*` 接口与绑定表 |
| [生产部署、本地开发与 FAQ](./wiki/Deployment-and-FAQ-zh.md) | 完整 Cloudflare 部署步骤、首次初始化清单、本地调试与常见问题排查 |

---

## 开源协议

本项目基于 [MIT License](./LICENSE) 开源。
