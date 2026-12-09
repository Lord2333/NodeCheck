# Production Deployment, Local Development & FAQ

[Home](./Home.md) | [简体中文](./Deployment-and-FAQ-zh.md)

---

## 1. Production Deployment (Cloudflare Workers)

### Prerequisites

- **Node.js** `>= 22` and **pnpm** `>= 10`
- A **Cloudflare** account (Free tier is sufficient; Workers, D1, and Queues are all available on Free)
- Authenticated Wrangler CLI (`npx wrangler login` or `CLOUDFLARE_API_TOKEN`)
- *(Optional)* **Go 1.24+** or **Docker** if deploying self-hosted `packages/probe-agent`

### Step-by-Step Guide

1. **Install dependencies & build**:
   ```bash
   pnpm install --frozen-lockfile
   pnpm build
   ```

2. **Provision Cloudflare D1 & Queues**:
   ```bash
   npx wrangler d1 create nodecheck-db
   npx wrangler queues create nodecheck-check-queue
   npx wrangler queues create nodecheck-dlq
   ```

3. **Configure `wrangler.jsonc`**:
   Replace `database_id` and `routes` (or remove `routes` and set `"workers_dev": true` if you don't use a custom domain):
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
         "database_id": "<YOUR_D1_DATABASE_ID>",
         "migrations_dir": "migrations"
       }
     ]
   }
   ```

4. **Apply remote D1 migrations**:
   ```bash
   npx wrangler d1 migrations apply nodecheck-db --remote
   ```

5. **Upload Worker Secrets**:
   ```bash
   openssl rand -base64 32 | npx wrangler secret put APP_MASTER_KEY
   npx wrangler secret put INIT_ADMIN_PASSWORD
   openssl rand -hex 24 | npx wrangler secret put CRON_SECRET   # Optional
   ```

6. **Deploy & verify**:
   ```bash
   npx wrangler deploy
   curl https://nodecheck.example.com/api/v1/health
   # Expected: {"ok":true,"data":{"status":"ok","service":"nodecheck","ts":...}}
   ```

### Workaround When Free 5-Cron Account Limit Is Full

1. Remove `"triggers": { "crons": ["* * * * *"] }` from `wrangler.jsonc`.
2. Set `CRON_SECRET` via `npx wrangler secret put CRON_SECRET`.
3. Trigger the scheduler every minute from any external cron service (e.g., cron-job.org, self-hosted crontab, or GitHub Actions):
   ```bash
   curl -X POST https://nodecheck.example.com/api/v1/system/cron-webhook \
     -H "X-Cron-Secret: <YOUR_CRON_SECRET>"
   ```

### Post-Deployment Quick Start

1. Open your deployed URL and sign in with `INIT_ADMIN_PASSWORD`.
2. Go to **Settings → Change Admin Password** (switches to PBKDF2-SHA256 and revokes the bootstrap session).
3. Add at least one **Probe Provider** (Globalping works immediately without a token at 250/h, or 500/h with a free GitHub token; optionally add Self-Hosted Go agents or BtProbe) and click **Test / Check Quota**.
4. Go to **Nodes → Import Nodes** to paste URIs/Clash YAML/sing-box JSON (parsed locally in browser) or add an encrypted subscription URL.
5. Go to **Notifications** to configure channels, send a test alert, and create a 3D policy.
6. Go to **Check Plans** to create a `quota_saver` schedule and verify daily quota safety in the **Cost & Quota Calculator**.

---

## 2. Local Development & Testing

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

Trigger a local scheduled Cron tick anytime:

```bash
curl "http://127.0.0.1:8787/cdn-cgi/local/scheduled"
```

### Automated Test Suite & Workspace Scripts

| Command | Scope | Verified Coverage |
| --- | --- | --- |
| `pnpm test` | All TypeScript workspaces | **16 test files / 43 tests**: `@nodecheck/shared` (6), `@nodecheck/web` (2 UI), `@nodecheck/worker` (35 Miniflare/D1 tests covering 23-table schema, crypto/SSRF/redaction, all 4 adapters, 6-state verdict engine, IANA Cron, chunked queues, subscription sync, 9 notification channels, maintenance/R2 archive, CF Access JWKS) |
| `cd packages/probe-agent && go test -v ./...` | Go probe agent | **2 test suites**: HMAC ±60s replay protection, SSRF block, error classes & honest ICMP handling |
| `pnpm typecheck` | Full monorepo | Strict `tsc --noEmit` across `shared`, `worker`, and `web` |
| `pnpm build` | Production build | `shared` check → Vite build `apps/web/dist` → Wrangler dry-run check |
| `pnpm cf-typegen` | Bindings types | Regenerates `apps/worker/worker-configuration.d.ts` |

---

## 3. Troubleshooting & FAQ

- **Why did remote subscription sync return `skipped_too_large`?**
  To protect Cloudflare Workers Free's 10 ms CPU budget, server-side sync caps downloads at **512 KB** and refuses complex YAML anchors/aliases (`&anchor` / `*alias` / `<<:`). Download the file locally and use **Nodes → Import Nodes → Upload YAML/JSON** so your browser parses it cleanly with zero Worker CPU impact.
- **Why does a healthy node show `"ICMP Ping 全部超时"` in its explanation?**
  Many servers drop ICMP packets while TCP service ports remain reachable. NodeCheck intentionally never fails a node on ICMP alone; TCPing is the authoritative availability signal.
- **Why did `endpoint_unreachable` say `"本计划未配置海外对照探针，无法区分机器故障与跨境受限"`?**
  To prevent false "blocked" verdicts, `suspected_cross_border_restricted` requires at least one healthy `overseas` TCP probe group alongside ≥ 2 failed mainland China ISP groups whose domestic control targets pass. Add a free Globalping `overseas` stage to enable cross-border differentiation.
- **Why does replaying a `queue_submit_chunk` or `queue_poll_chunk` DLQ entry return HTTP `409 IMMUTABLE_BATCH`?**
  Finalized batches are strictly immutable and upstream results expire (e.g., BtProbe 30-min TTL). Replaying old check chunks risks stale results or duplicate paid billing. Dismiss the dead letter and start a fresh manual check; `queue_notify` dead letters can always be safely replayed.
- **Does `packages/probe-agent` support `icmp_ping`?**
  Not by design — raw ICMP sockets require root or `CAP_NET_RAW`. Use `probe-agent` for zero-cost `tcping`, `dns`, and custom-SNI `tls_sni`, and pair it with Globalping or BtProbe if you also want ICMP diagnostics.
