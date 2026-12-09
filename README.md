# NodeCheck

<div align="center">

**Zero-Cost-First Multi-Region Node Endpoint Monitoring & Diagnostics Platform on Cloudflare Workers**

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

### Latest Update — `v1.0.0` (2026-12-08)

- **Full-Stack Cloudflare Workers Production Release**: Shipped the complete single-Worker platform (`apps/worker` + `apps/web` Static Assets + `@nodecheck/shared` + Go `packages/probe-agent`) backed by a 23-table D1 schema and chunked Queues (`CHECK_QUEUE` + `CHECK_DLQ`).
- **Multi-Provider & Verdict Engine**: Completed Globalping, Self-Hosted Go Fleet, BtProbe (`宝塔拨测`), and TCPTest adapters, deterministic 6-state verdict engine (`v1.0`) with regional control isolation, IPv4/IPv6 split, and per-plan hysteresis.
- **Web Console & Zero-Cost Controls**: Delivered all 6 pages plus browser-local credential-stripping import drawer, node evidence drawer, visual IANA Cron editor, safe DLQ replay, and real-time Dual-Dimension Cost & Quota Calculator.
- **Operations & Security**: Added 9 notification channels with 3D policies, optional R2 observation archival, Cloudflare Access RS256 JWKS verification, external `CRON_SECRET` webhook fallback, and 45 passing automated tests (43 Vitest + 2 Go).

### Previous Updates

- **`v0.2.0` (2026-12-07)**: Finalized the Workers Free-first Plan B architecture (`V0.2.md`) after Builder Check review and broke implementation into 4 milestones / 14 TDD tasks.
- **`v0.1.0` (2026-12-06)**: Established NodeCheck's initial concept around credential-free endpoint monitoring, three-object probing, 6-state verdicts, and multi-channel alerting (`V0.1.md`).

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

### Deploy to Cloudflare Workers

Requires **Node.js ≥ 22**, **pnpm ≥ 10**, and an authenticated **Wrangler CLI** (`npx wrangler login`).

```bash
# 1. Install dependencies & build SPA + Worker
pnpm install --frozen-lockfile
pnpm build

# 2. Create D1 database & Queues (copy the returned database_id into wrangler.jsonc)
npx wrangler d1 create nodecheck-db
npx wrangler queues create nodecheck-check-queue
npx wrangler queues create nodecheck-dlq

# 3. Update database_id and routes (or set workers_dev: true) in wrangler.jsonc, then migrate
npx wrangler d1 migrations apply nodecheck-db --remote

# 4. Configure required Secrets
openssl rand -base64 32 | npx wrangler secret put APP_MASTER_KEY
npx wrangler secret put INIT_ADMIN_PASSWORD
openssl rand -hex 24 | npx wrangler secret put CRON_SECRET   # Optional: external cron webhook

# 5. Deploy & verify
npx wrangler deploy
curl https://<your-domain>/api/v1/health
```

> **Free 5-Cron limit full?** Remove `triggers.crons` from `wrangler.jsonc`, set `CRON_SECRET`, and call `POST /api/v1/system/cron-webhook` with header `X-Cron-Secret` every minute from any external cron service.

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
pnpm --filter @nodecheck/web build
printf "INIT_ADMIN_PASSWORD=DevPassword123!\nAPP_MASTER_KEY=MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n" > .dev.vars
npx wrangler d1 migrations apply nodecheck-db --local
npx wrangler dev --local --port 8787

# Run full automated test suites (43 Vitest + 2 Go tests)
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
