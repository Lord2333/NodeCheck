<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./img/logo-wordmark-white.png" />
  <source media="(prefers-color-scheme: light)" srcset="./img/logo-wordmark.png" />
  <img src="./img/logo-wordmark.png" alt="NodeCheck" width="360" />
</picture>

**Zero-Cost-First Multi-Region Node Endpoint Monitoring & Diagnostics Platform on Cloudflare Workers**

[![Version](https://img.shields.io/badge/Version-V1.0.3-0EA5E9)](https://github.com/Lord2333/NodeCheck)
[![Cloudflare Workers](https://img.shields.io/badge/Cloudflare-Workers%20%2B%20D1%20%2B%20Queues-F38020?logo=cloudflare&logoColor=white)](https://developers.cloudflare.com/workers/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8%2B-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![Go Probe Agent](https://img.shields.io/badge/Go%20Probe%20Agent-1.24-00ADD8?logo=go&logoColor=white)](./packages/probe-agent)
[![License: MIT](https://img.shields.io/badge/License-MIT-10B981.svg)](./LICENSE)

**English** | [简体中文](./README_zh.md) | [Wiki Documentation](./wiki/Home.md)

</div>

---

<p align="center">
  <img src="./img/dashboard.png" alt="NodeCheck System Overview Dashboard" width="100%" />
</p>

**NodeCheck** is a self-hosted endpoint monitoring and diagnostics console built to run comfortably on **Cloudflare Workers Free (\$0/month)** while scaling seamlessly to Workers Paid. It probes endpoints from overseas and mainland China ISP networks using **zero-cost probes first** (**Globalping** + optional **self-hosted Go probe-agent**) alongside hosted APIs (**BtProbe / 宝塔拨测**, **TCPTest**), while **never persisting proxy credentials** (UUIDs, passwords, or private keys).

---

## Key Features

- **Zero-Cost First & Built-In Quota Estimator**: Engineered around Workers Free limits (10 ms CPU, 50 subrequests, D1 100k writes/day, Queues 10k ops/day), with an interactive **Dual-Dimension Cost & Quota Calculator** and one-click zero-cost preset.
- **Zero Proxy Credential Persistence**: Browser-local pre-parsing strips UUIDs, passwords, and private keys from `ss://`, `vmess://`, `vless://`, `trojan://`, Base64, Clash/Mihomo YAML, and sing-box JSON before anything reaches the server; remote subscriptions use a 10 ms-safe streaming Clash extractor + AES-256-GCM encrypted URLs.
- **Deterministic 6-State Verdict Engine (`v1.0`)**: Decouples TCPing, ICMP Ping, DNS, and custom-SNI TLS; uses regional control targets (`223.5.5.5` / `1.1.1.1`) and per-`(node, plan)` hysteresis to clearly distinguish `endpoint_unreachable`, `suspected_cross_border_restricted`, `partial_degraded` (incl. IPv4/IPv6 dual-stack), `healthy`, `check_error_indeterminate`, and `unsupported_protocol`.
- **Two-Stage Probing & Self-Hosted Go Agent**: Run lightweight `quota_saver` sentinels first and auto-escalate only failing nodes to full 3-ISP review; add \$0 Go `probe-agent` instances (< 15 MB RAM) with HMAC-SHA256 replay protection and REALITY-compatible custom-SNI TLS.
- **9 Notification Channels & 3D Policies**: Orthogonal **Content × Aggregation × Trigger** rules with per-node cooldown and quiet hours across Telegram, Feishu (HMAC), WeCom, PushPlus, Email (Resend / Brevo / Cloudflare), Webhook, and Apprise.
- **Hardened Single-Instance Security**: PBKDF2-SHA256 (100k iterations), 5-fail/15-min IP lockout, HttpOnly sessions, CSRF guard, AES-256-GCM + record-scoped AAD, full SSRF/log redaction, and optional **Cloudflare Access JWT** (`off` / `dual_layer` / `sso_bypass`).

> **Scope note**: NodeCheck monitors **endpoint connectivity** (TCP/ICMP/DNS/SNI), not proxy protocol authentication or throughput. UDP-only protocols (`hysteria2`, `tuic`, `wireguard`) are tagged `unsupported_protocol`.

---

## Project Progress

<!-- Changelog convention: Keep detailed bullets ONLY for the Latest release. When adding a new release, condense the previous Latest release into a single sentence under "Previous Updates". -->

### Latest Update — `V1.0.3` (2026-12-10)

- **System Update Checker & Navigation Polish**: Added server-side GitHub update checking (Releases API with `main/package.json` fallback and 6-hour D1 cache), a **System Update** card in `Settings → Security & Access`, header/sidebar **New Version** indicators, and renamed the submenu `IPv6 & Diagnostics` → `Network & Diagnostics`.
- **One-Click Cloudflare Deploy & AI Deploy Prompt**: Added the official **Deploy to Cloudflare** button (with `cf` CLI pnpm-monorepo setup guidance), a copy-paste **AI Deployment Prompt**, and updated CLI deployment instructions to match `cloudflare.config.ts` & `cf` CLI.
- **Diagnostics & Stability Fixes**: Added bulk **Manual Probe** (`POST /api/v1/nodes/check-now`) on the Nodes page, multi-select BtProbe node filtering in Settings, and live evidence auto-refresh fixes in the Node Detail drawer.

### Previous Updates

- **`V1.0.2` (2026-12-10)**: Shipped console UI/UX upgrades including pinned sidebar & warning banners, level-2 `Settings` submenus, a floating Cost Calculator modal in Plans, rich-text formatting for Telegram/Feishu/WeCom/PushPlus alerts, and unified brand logos & favicons.
- **`V1.0.1` (2026-12-09)**: Completed live debugging for Globalping and BtProbe (`宝塔拨测`), introduced the official NodeCheck project logo, and squashed minor UI display bugs.
- **`V1.0.0` (2026-12-08)**: Shipped the initial full-stack single-Worker release featuring the 23-table D1 schema, chunked Queues, 4 probe adapters + Go agent, deterministic 6-state verdict engine, 9-channel 3D notifications, Cost & Quota Calculator, and Cloudflare Access JWT.
- **`V0.2.0` (2026-12-07)**: Finalized the Workers Free-first Plan B architecture (`V0.2.md`) after Builder Check review and broke implementation into 4 milestones / 14 TDD tasks.
- **`V0.1.0` (2026-12-06)**: Established NodeCheck's initial concept around credential-free endpoint monitoring, three-object probing, 6-state verdicts, and multi-channel alerting (`V0.1.md`).

---

## Screenshots

<table>
  <tr>
    <td align="center" width="50%">
      <img src="./img/nodes.png" alt="Nodes and Subscriptions" /><br/>
      <sub><b>Nodes & Subscriptions</b> — Credential-free endpoint catalog & 6-state badges</sub>
    </td>
    <td align="center" width="50%">
      <img src="./img/import-drawer.png" alt="Browser Local Import Drawer" /><br/>
      <sub><b>Local Pre-Parse Import</b> — Strips proxy secrets in-browser before upload</sub>
    </td>
  </tr>
  <tr>
    <td align="center">
      <img src="./img/node-detail.png" alt="Node Diagnostics Drawer" /><br/>
      <sub><b>Node Evidence Chain</b> — Multi-ISP observations, rule v1.0 & hysteresis trend</sub>
    </td>
    <td align="center">
      <img src="./img/plans.png" alt="Check Plans and Cron Editor" /><br/>
      <sub><b>Check Plans</b> — Visual 5-field Cron, IANA timezone & 5 upcoming runs preview</sub>
    </td>
  </tr>
  <tr>
    <td align="center">
      <img src="./img/history.png" alt="History and Observation Matrix" /><br/>
      <sub><b>History & Safe DLQ</b> — Batch timeline, IPv4/IPv6 matrix & immutable batch guard</sub>
    </td>
    <td align="center">
      <img src="./img/notifications.png" alt="Notifications Center" /><br/>
      <sub><b>3D Notifications</b> — 9 encrypted channels, cooldown & delivery logs</sub>
    </td>
  </tr>
  <tr>
    <td align="center">
      <img src="./img/cost-calculator.png" alt="Dual-Dimension Cost Calculator" /><br/>
      <sub><b>Cost & Quota Calculator</b> — Live CF Free quota & probe spend simulator</sub>
    </td>
    <td align="center">
      <img src="./img/settings-providers.png" alt="Providers and Security Settings" /><br/>
      <sub><b>Providers & Access</b> — Probe accounts, Go agent fleet & Cloudflare Access JWT</sub>
    </td>
  </tr>
</table>

---

## Architecture at a Glance

```mermaid
flowchart LR
    UI["React 19 SPA<br/>(Static Assets)"] --> API["Hono REST API<br/>(/api/v1/*)"]
    API --> D1[("Cloudflare D1<br/>(23 Tables)")]
    CRON["Minute Cron (* * * * *)<br/>or /system/cron-webhook"] --> D1
    CRON --> Q["Cloudflare Queues<br/>(Chunked Submit / Poll / Notify)"]
    Q --> PROBES["Probe Adapters<br/>Globalping · Go Agent · BtProbe · TCPTest"]
    PROBES --> ENGINE["6-State Verdict Engine (v1.0)<br/>+ 3D Notification Dispatcher"]
    ENGINE --> D1
    Q -.->|"Retries exhausted"| DLQ["CHECK_DLQ → dlq_messages"]
```

| Layer | Stack |
| --- | --- |
| **Platform** | Cloudflare Workers (`nodejs_compat`), Workers Static Assets, D1, Queues, Cron Triggers, optional R2 & Email |
| **Backend** | TypeScript 5.8+, Hono 4, Zod 4, Drizzle ORM, WebCrypto (`PBKDF2-SHA256` / `AES-256-GCM`) |
| **Frontend** | React 19, Vite 8, Tailwind CSS 4, `lucide-react` |
| **Self-Hosted Probe** | Go 1.24 stdlib-only static binary / Alpine Docker image (`packages/probe-agent`) |

---

## Quick Start

### Option 1: One-Click Deploy to Cloudflare Workers

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Lord2333/NodeCheck)

NodeCheck uses `cloudflare.config.ts` (`cf` CLI) inside a pnpm workspace monorepo. On the first deploy, `cf deploy` **automatically provisions** the D1 database (`nodecheck-db`) and Queues (`nodecheck-check-queue`, `nodecheck-dlq`) in your account:

1. **Adjust Build & Deploy commands on the setup page** *(Cloudflare pre-fills root `npx cf` commands, which must target `@nodecheck/web` in this workspace)*:
   - **Build command**: `pnpm build`
   - **Deploy command**: `pnpm --filter @nodecheck/web exec cf deploy --prebuilt`
2. **Apply D1 migrations (one-time)**: After the first deploy creates `nodecheck-db`, locate its Database ID in **Cloudflare Dashboard → Storage & Databases → D1** (or run `pnpm exec cf d1 list --name nodecheck-db`) and apply the SQL files under [`./migrations`](./migrations) via the D1 Console or `pnpm exec cf d1 migrations apply <DATABASE_ID>`.
3. **Add 2 required Secrets**: Because `cf` repositories skip setup-page secret prompts, open **Workers & Pages → `<your-worker>` → Settings → Variables and Secrets** and add as **Secret**:
   - `APP_MASTER_KEY` — random 32-byte Base64 key (generate via `openssl rand -base64 32`)
   - `INIT_ADMIN_PASSWORD` — initial admin console password (change it after first login)
   - *(Optional)* `CRON_SECRET` — only needed if your Free account's 5 Cron Triggers are full and you call `/api/v1/system/cron-webhook` externally.
4. Visit `https://<your-worker>.workers.dev` (or bind a Custom Domain) and verify `GET /api/v1/health` returns `{"ok":true}`.

### Option 2: Deploy with Your AI Assistant

Send the following prompt to your AI coding assistant (e.g., Claude Code, Codex, Cursor, Antigravity, or any agent with terminal access) to deploy NodeCheck for you:

> **Tip**: If you plan to do **secondary development / customization**, fork this repository first and replace `https://github.com/Lord2333/NodeCheck` in the prompt below with **your own repository URL**.

```text
Please help me deploy NodeCheck (https://github.com/Lord2333/NodeCheck) to my Cloudflare Workers account.
(Note: If you plan to do secondary development, replace the repository URL above with your own repository URL before sending.)

Follow these steps carefully:
1. Clone the repository URL above and inspect package.json, cloudflare.config.ts, apps/web/cloudflare.config.ts, and migrations/*.sql.
2. Verify Node.js >= 22.18, pnpm >= 10, and Cloudflare CLI authentication (`pnpm exec cf auth whoami`). If not logged in, guide me through `pnpm exec cf auth login` or using `CLOUDFLARE_API_TOKEN` without printing any token values.
3. Before modifying config or deploying, ask me only for: (a) desired Worker name (default: nodecheck), (b) whether to bind a custom domain or use *.workers.dev, and (c) whether my Cloudflare Free account has already used all 5 Cron Triggers (if full, remove `triggers.scheduled` from cloudflare.config.ts and configure `CRON_SECRET` for external cron calls to `POST /api/v1/system/cron-webhook`).
4. Run `pnpm install --frozen-lockfile`, `pnpm build`, and `pnpm run deploy` so `cf deploy` automatically provisions D1 (`nodecheck-db`) and Queues (`nodecheck-check-queue`, `nodecheck-dlq`).
5. Find the created `nodecheck-db` Database ID via `pnpm exec cf d1 list --name nodecheck-db` and apply all remote migrations via `pnpm exec cf d1 migrations apply <DATABASE_ID>`.
6. Generate a random 32-byte Base64 `APP_MASTER_KEY` and a strong `INIT_ADMIN_PASSWORD` (plus `CRON_SECRET` if needed), upload them securely via `pnpm --filter @nodecheck/web exec cf deploy --prebuilt --secrets-file <temp-env-file>` (or `cf workers secrets update`), and immediately delete the temporary secrets file. Never commit secrets to git.
7. Verify `GET https://<deployed-url>/api/v1/health` succeeds, then give me the console URL, initial admin password, and quick post-login setup steps.
```

### Option 3: Manual CLI Deploy (`cf` CLI)

Requires **Node.js ≥ 22.18**, **pnpm ≥ 10**, and an authenticated **Cloudflare CLI (`cf`)**.

```bash
# 1. Install dependencies & sign in to Cloudflare
pnpm install --frozen-lockfile
pnpm exec cf auth login

# 2. Build & run initial deploy (auto-provisions nodecheck-db & Queues)
pnpm build
pnpm --filter @nodecheck/web exec cf deploy --prebuilt

# 3. Find the auto-provisioned D1 Database ID & apply remote migrations
pnpm exec cf d1 list --name nodecheck-db
pnpm exec cf d1 migrations apply <DATABASE_ID>

# 4. Upload required Secrets atomically (delete the temp file immediately)
cat <<EOF > /tmp/nodecheck.secrets.env
APP_MASTER_KEY=$(openssl rand -base64 32)
INIT_ADMIN_PASSWORD=ChangeMe-StrongPassword-123!
# CRON_SECRET=$(openssl rand -hex 24)   # Optional: external cron webhook
EOF
pnpm --filter @nodecheck/web exec cf deploy --prebuilt --secrets-file /tmp/nodecheck.secrets.env
rm -f /tmp/nodecheck.secrets.env

# 5. Verify health endpoint
curl https://<your-domain>/api/v1/health
```

> **Free 5-Cron limit full?** Remove `triggers.scheduled({ schedule: '* * * * *' })` from [`cloudflare.config.ts`](./cloudflare.config.ts), set `CRON_SECRET`, and call `POST /api/v1/system/cron-webhook` with header `X-Cron-Secret` every minute from any external cron service.

### Optional: Deploy a \$0 Self-Hosted Go Probe Agent

```bash
cd packages/probe-agent && docker build -t nodecheck-probe-agent .
docker run -d --name nodecheck-agent --restart unless-stopped -p 127.0.0.1:8088:8088 \
  -e AGENT_SECRET="$(openssl rand -hex 24)" -e AGENT_CODE="sh-ct-01" -e AGENT_GROUP="cn_ct" \
  nodecheck-probe-agent
```

Expose over HTTPS (Caddy / Nginx / Cloudflare Tunnel) and register it under **Settings → Self-Hosted Probe Agents**.

### Local Development & Testing

```bash
printf "INIT_ADMIN_PASSWORD=DevPassword123!\nAPP_MASTER_KEY=MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n" > apps/web/.dev.vars
pnpm --filter @nodecheck/web exec cf d1 migrations apply nodecheck-db --local --dir ../../migrations
pnpm dev

# Run full automated test suites (Vitest + Go)
pnpm test && (cd packages/probe-agent && go test -v ./...)
```

---

## Documentation (GitHub Wiki)

Detailed engineering guides, formulas, schemas, and API specs live in [`wiki/`](./wiki/Home.md) (structured for direct push to GitHub Wiki):

| Wiki Page | Contents |
| --- | --- |
| [Architecture & Free Tier](./wiki/Architecture-and-Free-Tier.md) | Design boundaries, full Mermaid topology, monorepo tree, Workers Free mitigations & Cost Calculator formulas |
| [Providers & Go Agent](./wiki/Providers-and-Go-Agent.md) | Capability matrix, `stages_config_json` two-stage pipeline, Go `probe-agent` protocol & circuit breaker |
| [Verdict Engine & Import](./wiki/Verdict-Engine-and-Import.md) | `S0 → S5` state machine, default thresholds, regional controls, dual-stack, 10 ms-safe Clash streaming parser |
| [Scheduler, Queues & Notifications](./wiki/Scheduler-Queues-and-Notifications.md) | Minute Cron loop, chunked Queues, `queueSaverMode`, safe DLQ replay, 3D policy & 9 notification channels |
| [Security, Schema & API](./wiki/Security-Schema-and-API.md) | Crypto/SSRF/CF Access JWT architecture, 23-table D1 schema overview, complete `/api/v1/*` reference & bindings |
| [Deployment & FAQ](./wiki/Deployment-and-FAQ.md) | Full Cloudflare deployment walkthrough, post-deploy checklist, local testing & troubleshooting FAQ |

---

## License

This project is open-sourced under the [MIT License](./LICENSE).
