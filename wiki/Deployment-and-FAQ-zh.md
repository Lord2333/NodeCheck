# 生产部署、本地开发与常见问题（FAQ）

[Wiki 首页](./Home.md) | [English](./Deployment-and-FAQ.md)

---

## 1. Cloudflare Workers 生产部署指南

### 前置要求

- **Node.js** `>= 22` 与 **pnpm** `>= 10`
- **Cloudflare** 账号（Free 免费套餐即可完整运行 Workers、D1 与 Queues）
- 已登录 Wrangler CLI（`npx wrangler login` 或配置 `CLOUDFLARE_API_TOKEN`）
- *（可选）* 如需部署自建探针 `packages/probe-agent`，准备 **Go 1.24+** 或 **Docker**

### 分步部署流程

1. **安装依赖并构建前端资源**：
   ```bash
   pnpm install --frozen-lockfile
   pnpm build
   ```

2. **创建 Cloudflare D1 数据库与 Queues 队列**：
   ```bash
   npx wrangler d1 create nodecheck-db
   npx wrangler queues create nodecheck-check-queue
   npx wrangler queues create nodecheck-dlq
   ```

3. **修改 `wrangler.jsonc`**：
   将 `database_id` 与域名替换为你自己的配置（若无自定义域名，可删除 `routes` 并启用 `"workers_dev": true`）：
   ```jsonc
   {
     "name": "nodecheck",
     "main": "apps/worker/src/index.ts",
     "compatibility_date": "2026-12-07",
     "compatibility_flags": ["nodejs_compat"],
     "routes": [
       { "pattern": "nodecheck.example.com", "custom_domain": true }
     ],
     "triggers": { "crons": ["* * * * *"] },
     "assets": {
       "directory": "apps/web/dist",
       "binding": "ASSETS",
       "not_found_handling": "single-page-application",
       "run_worker_first": ["/api/*"]
     },
     "d1_databases": [
       {
         "binding": "DB",
         "database_name": "nodecheck-db",
         "database_id": "<替换为你的 D1 database_id>",
         "migrations_dir": "migrations"
       }
     ]
   }
   ```

4. **执行远程 D1 数据库迁移**：
   ```bash
   npx wrangler d1 migrations apply nodecheck-db --remote
   ```

5. **配置 Worker Secrets**：
   ```bash
   openssl rand -base64 32 | npx wrangler secret put APP_MASTER_KEY
   npx wrangler secret put INIT_ADMIN_PASSWORD
   openssl rand -hex 24 | npx wrangler secret put CRON_SECRET   # 可选
   ```

6. **部署并验证健康状态**：
   ```bash
   npx wrangler deploy
   curl https://nodecheck.example.com/api/v1/health
   # 正常返回: {"ok":true,"data":{"status":"ok","service":"nodecheck","ts":...}}
   ```

### Cloudflare Free 账号 5 个 Cron 配额已满时的替代方案

1. 删除 `wrangler.jsonc` 中的 `"triggers": { "crons": ["* * * * *"] }`。
2. 通过 `npx wrangler secret put CRON_SECRET` 配置密钥。
3. 使用任意免费外部定时服务（如 cron-job.org、自建 crontab 或 GitHub Actions）每分钟调用一次：
   ```bash
   curl -X POST https://nodecheck.example.com/api/v1/system/cron-webhook \
     -H "X-Cron-Secret: <你的 CRON_SECRET>"
   ```

### 部署后首次初始化清单

1. 访问你的部署域名，使用 `INIT_ADMIN_PASSWORD` 登录控制台。
2. 前往 **设置 → 修改管理员密码** 完成改密（自动切换为 PBKDF2-SHA256 并吊销初始会话）。
3. 添加至少一个 **拨测源**（Globalping 免认证即可用 250/h，免费 GitHub Token 500/h；可选添加自建 Go 探针或宝塔拨测），点击**测试/查额**验证。
4. 前往 **节点 → 导入节点** 粘贴链接/上传 Clash YAML（浏览器本地剥离凭据）或添加加密订阅源。
5. 前往 **通知** 添加渠道、测试发送并创建三维通知策略。
6. 前往 **检测计划** 创建 `quota_saver` 计划，并在设置页**双维度成本计算器**确认处于绿色安全区。

---

## 2. 本地开发与自动化测试

```bash
pnpm install --frozen-lockfile
pnpm --filter @nodecheck/web build

cat > .dev.vars <<'EOF'
INIT_ADMIN_PASSWORD=DevPassword123!
APP_MASTER_KEY=MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
CRON_SECRET=local-dev-cron-secret
EOF

npx wrangler d1 migrations apply nodecheck-db --local
npx wrangler dev --local --port 8787
```

本地手动触发一次定时 Cron 调度：

```bash
curl "http://127.0.0.1:8787/cdn-cgi/local/scheduled"
```

### 常用脚本与测试覆盖

| 命令 | 覆盖范围 | 已验证测试项 |
| --- | --- | --- |
| `pnpm test` | 全部 TypeScript 包 | **16 个测试文件 / 43 项测试**：`@nodecheck/shared` (6)、`@nodecheck/web` (2 UI)、`@nodecheck/worker` (35 项 Miniflare/D1 测试覆盖 23 表、加密/SSRF/脱敏、4 大适配器、6 态判定、IANA Cron、分片队列、订阅同步、9 大通知渠道、维护/R2 归档、CF Access JWKS) |
| `cd packages/probe-agent && go test -v ./...` | Go 自建探针 | **2 组单元测试**：HMAC ±60s 防重放、私网 SSRF 拦截、错误分类与 ICMP 诚实拒绝 |
| `pnpm typecheck` | 全仓库 TypeScript | 对 `shared`、`worker`、`web` 执行严格 `tsc --noEmit` |
| `pnpm build` | 完整构建验证 | `shared` 检查 → Vite 打包 `apps/web/dist` → Wrangler dry-run 构建校验 |
| `pnpm cf-typegen` | Cloudflare 类型 | 重新生成 `apps/worker/worker-configuration.d.ts` |

---

## 3. 常见问题与排查（FAQ）

- **为什么远程订阅同步返回 `skipped_too_large`？**
  为保护 Workers Free 的 10ms CPU 限制，服务端订阅同步限制体积上限为 **512 KB**，且不解析复杂 YAML 锚点/别名（`&anchor` / `*alias` / `<<:`）。请下载到本地后通过 **节点 → 导入节点 → 上传 YAML/JSON** 走浏览器本地解析。
- **为什么状态为“正常”的节点详情里会提示“ICMP Ping 全部超时”？**
  大量云服务器与防火墙会主动禁 Ping，但业务 TCP 端口完全可用。NodeCheck 严格以多地 TCPing 作为可用性主判据，ICMP 仅作为诊断参考，绝不单独触发误报。
- **为什么节点报 `端点连接失败` 时附带提示“本计划未配置海外对照探针，无法区分机器故障与跨境受限”？**
  为避免误报，只有在配置了海外对照探针且海外正常、大陆至少 2 家运营商失败且国内对照正常时，系统才会输出 `疑似跨境访问受限`。为计划添加一个免费的 Globalping `overseas` 阶段即可开启跨境区分能力。
- **为什么在死信队列重放 `queue_submit_chunk` 或 `queue_poll_chunk` 返回 `409 IMMUTABLE_BATCH`？**
  已结算批次严格不可变，且上游结果会过期（如宝塔 30 分钟过期）。重放旧探测任务可能导致结果失效或付费 API 重复扣费。请直接丢弃并按需手动发起新一轮检测；`queue_notify` 死信始终支持一键安全重放。
- **自建 Go 探针 `packages/probe-agent` 支持 `icmp_ping` 吗？**
  设计上默认不启用。Go 发起原生 ICMP 需要 root 或 `CAP_NET_RAW` 特权。建议使用 `probe-agent` 承担零成本 `tcping`、`dns` 与独立 `tls_sni` 探测，搭配 Globalping 或宝塔拨测获取 ICMP 诊断。
