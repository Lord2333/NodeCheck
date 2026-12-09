# Architecture, Workers Free Limits & Cost Calculator

[Home](./Home.md) | [简体中文](./Architecture-and-Free-Tier-zh.md)

---

## 1. Core Design Boundaries

| Boundary | Behavior |
| --- | --- |
| **Endpoint connectivity, not proxy tunneling** | NodeCheck does **not** run `sing-box` / `Mihomo` cores or test proxy authentication/throughput; UDP-only protocols (`hysteria2`, `tuic`, `wireguard`) are explicitly tagged `udp_unsupported`. |
| **Evidence-based cross-border diagnosis** | Never asserts "confirmed GFW block". Only outputs `suspected_cross_border_restricted` when overseas probes pass, ≥ 2 mainland China ISPs fail, and domestic control targets succeed. |
| **Single-instance self-hosted model** | Built for personal or small-team ops (single admin password + optional Cloudflare Access SSO/dual-layer), not multi-tenant SaaS billing. |
| **Zero duplicate paid billing** | Credit-billed providers without idempotency keys are **never** blind-retried on uncertain submit timeouts (`SUBMIT_TIMEOUT_UNCERTAIN`), and finalized batches are strictly immutable against DLQ replay. |

---

## 2. Logical Topology (Plan B Architecture)

NodeCheck implements **Plan B (Single Minute Cron + Chunked Cloudflare Queues Delayed Polling + Optional ≥ 60s Cron Queue-Saver Mode)** inside a single deployable Cloudflare Worker:

```mermaid
flowchart TD
    UI["Web Console SPA (React 19 + Tailwind 4)<br/>Cloudflare Workers Static Assets"] -->|"Same-Origin HTTPS /api/v1/* + X-NC-CSRF: 1"| API["Hono + Zod REST API<br/>(apps/worker)"]
    API --> D1[("Cloudflare D1<br/>23 Tables · Restrained Indexes")]
    API -->|"Manual Check / Test Notify"| Q["CHECK_QUEUE<br/>(nodecheck-check-queue)"]

    CRON["Single Cron Trigger (* * * * *)<br/>or External POST /api/v1/system/cron-webhook"] --> TICK["Minute Scheduler Tick<br/>• Auto-resume budgets & circuits<br/>• Evaluate IANA Cron plans<br/>• Dispatch transactional Outbox<br/>• Advance queueSaverMode polls (≤30)<br/>• Force-finalize overdue batches<br/>• Sync ≤2 due subscriptions<br/>• UTC 03:00 rollup, R2 archive & LIMIT 2000 cleanup"]
    TICK --> D1
    TICK -->|"Chunked Batch Messages"| Q

    Q --> CONS["Queue Consumer (apps/worker)<br/>max_batch_size: 1 · max_retries: 3"]
    CONS -->|"submit / poll (concurrency ≤ 4)"| ADAPTER["Unified ProbeProviderAdapter"]
    ADAPTER --> GP["Globalping API (Free)<br/>250/h unauth · 500/h token"]
    ADAPTER --> SH["Self-Hosted Go Agent Fleet ($0)<br/>Sync batch ≤10 targets/HTTP POST"]
    ADAPTER --> BT["BtProbe / 宝塔拨测<br/>CN 3-ISP async API"]
    ADAPTER --> TCPT["TCPTest<br/>Secondary hosted API"]

    CONS -->|"In-progress: delaySeconds re-enqueue"| Q
    CONS -->|"Stage complete / deadline"| VERDICT["Deterministic 6-State Verdict Engine (v1.0)<br/>Per-(node,plan) Hysteresis + Global Severity Rollup"]
    VERDICT --> D1
    VERDICT -->|"quota_saver primary failure → review + regional control"| Q
    VERDICT -->|"Finalized → 3D Policy Filter"| Q
    CONS -->|"queue_notify"| NOTIFY["9-Channel Delivery Engine<br/>TG / Feishu / WeCom / PushPlus / Email / Webhook / Apprise"]
    NOTIFY --> D1
    Q -->|"Retries exhausted"| DLQ["CHECK_DLQ (nodecheck-dlq)<br/>Persist to dlq_messages (Immutable Batch Guard)"]
    TICK -.->|"Optional ARCHIVE_BUCKET"| R2[("Cloudflare R2<br/>Expired Observation Archive")]
```

---

## 3. Monorepo Directory Structure

```text
nodecheck/
├── package.json                                # Root pnpm workspace scripts (test, typecheck, build, cf-typegen)
├── pnpm-workspace.yaml                         # Workspace definition (packages/*, apps/*)
├── tsconfig.base.json                          # Shared strict TypeScript compiler options
├── wrangler.jsonc                              # Single Worker config: D1, Queues, DLQ, Assets, Cron, Observability
├── migrations/
│   └── 0001_init.sql                           # Complete 23-table D1 schema with restrained indexes
├── img/                                        # UI screenshots embedded in README.md & README_zh.md
├── wiki/                                       # Detailed GitHub Wiki documentation pages
├── packages/
│   ├── shared/                                 # @nodecheck/shared (used by both Worker & Web SPA)
│   │   ├── src/types/domain.ts                 # 6 statuses, severity weights, Zod DTOs, default thresholds/settings
│   │   ├── src/parsers/                        # normalize.ts, uri.ts, clash-stream.ts, structured.ts, index.ts
│   │   ├── src/cost-calculator/index.ts        # estimateSystemCost() & ZERO_COST_RECOMMENDED_PRESET
│   │   └── test/                               # 2 test suites (parsers & cost calculator)
│   └── probe-agent/                            # Optional $0 self-hosted lightweight probe (Go 1.24)
│       ├── main.go, auth.go, ssrf.go, prober.go, prober_test.go
│       └── Dockerfile                          # Multi-stage golang:1.24-alpine → alpine:3.21 static binary
└── apps/
    ├── worker/                                 # @nodecheck/worker (fetch + scheduled + queue single entrypoint)
    │   ├── src/
    │   │   ├── index.ts, env.ts
    │   │   ├── db/{schema.ts,client.ts}        # Drizzle ORM schema mirroring migrations/0001_init.sql
    │   │   ├── security/                       # crypto.ts, ssrf.ts, redact.ts, cf-access.ts
    │   │   ├── providers/                      # types.ts, registry.ts, globalping.ts, self-hosted.ts, bt-probe.ts, tcptest.ts
    │   │   ├── engine/{verdict.ts,rollup.ts}   # Deterministic 6-state verdict engine (v1.0) & multi-plan rollup
    │   │   ├── scheduler/                      # cron.ts, tick.ts, maintenance.ts
    │   │   ├── queue/{consumer.ts,handlers.ts} # Chunked submit/poll/finalize/notify & safe DLQ replay
    │   │   ├── subscriptions/sync.ts           # 512 KB cap, SHA-256 short-circuit, many-to-many soft removal
    │   │   ├── notifications/                  # policy.ts, channels.ts, wire.ts
    │   │   └── api/                            # app.ts + 10 REST route modules
    │   └── test/                               # 12 Vitest Miniflare integration & unit test suites
    └── web/                                    # @nodecheck/web (React 19 + Tailwind 4 SPA)
        ├── src/
        │   ├── App.tsx, lib/api.ts
        │   ├── components/                     # StatusBadge, ImportDrawer, NodeDetailDrawer, CronVisualEditor, CostCalculatorCard
        │   └── pages/                          # Login, Dashboard, Nodes, Plans, History, Notifications, Settings
        └── test/                               # 2 Vitest + Testing Library UI test suites
```

---

## 4. Cloudflare Workers Free Hard Limits & Mitigations

| Cloudflare Resource | Workers Free Limit | Workers Paid (\$5/mo) | NodeCheck Architectural Mitigation |
| --- | --- | --- | --- |
| **Workers CPU Time** | **10 ms / invocation** | 5 min | ① Manual/file imports parse **locally in the browser** (`parseNodeInputBrowser`); ② Server-side subscription sync uses a zero-allocation streaming Clash `proxies:` line extractor + 512 KB cap; ③ Native WebCrypto C++ `PBKDF2-SHA256` at 100k iterations + login rate limit |
| **Outbound Subrequests** | **50 / invocation** | 10,000 / invocation | Queue chunks cap tasks (`chunkSize` default `8`, max `15`) and enforce ≤ 30 effective external subrequests/chunk; Self-Hosted adapter batches ≤ 10 targets per HTTP POST per agent |
| **Simultaneous Connections** | **6 / invocation** | 6 / invocation | Internal concurrency pool strictly capped at **4** concurrent requests |
| **Cron Triggers** | **5 / account** | 1,000 / account | Globally registers **only 1** `* * * * *` Cron trigger; also exposes `POST /api/v1/system/cron-webhook` (`X-Cron-Secret`) if your account's 5-Cron quota is full |
| **D1 Rows Written** | **100,000 rows / day** (incl. index rows) | 50M rows / month | High-frequency tables (`probe_observations`, `check_tasks`) strictly cap secondary indexes at **≤ 2**; same-batch identical `endpoint_key` shares one TCPing; maintenance deletes in `LIMIT 2000` batches |
| **D1 Storage** | 500 MB safe budget (5 GB account total) | 5 GB+ | Tiered retention (`probe_observations` 14d default → `node_daily_stats` 365d) + optional R2 archival |
| **Queues Operations** | **10,000 ops / day** (`1 msg = 3 ops` ≈ 3,333 msgs/day) | 1M ops / month included | Tasks packed into chunks instead of 1 msg/node; customizable `pollIntervalSec`; optional **`queueSaverMode`** shifts ≥ 60s polling back to the minute Cron (0 polling queue ops) |
| **Workers Requests** | 100,000 / day | 10M / month included | 1,440 cron ticks + chunk messages + UI requests (typically < 5% of Free tier) |

---

## 5. Dual-Dimension Cost & Quota Estimator

The pure estimator function `estimateSystemCost()` in `packages/shared/src/cost-calculator/index.ts` powers both the Settings simulator and the Dashboard quota gauge:

- **Dimension 1 — Cloudflare Quota**:
  - **Queues ops/day**: `queuesOpsDay = ceil(totalMsgsDay) × 3`, where each plan's per-run messages equal `chunks1 × (1 + (1 - queueSaverMode) × k1) + chunks2 × (1 + (1 - queueSaverMode) × k2) + 1 (finalize) + avgNotifyMsgs`. Synchronous self-hosted probes have `k = 0`.
  - **D1 writes/day (with index amplification)**: `totalObsDay × 3` (2 indexes on `probe_observations`) `+ totalTasksDay × 12` (lifecycle updates + 2 indexes on `check_tasks`) `+ totalNodeSummariesDay × 8` `+ cleanupWrites`.
  - **Workers requests/day**: `1440 + queuesMsgsDay + avgUiReqDay`.
  - **D1 storage (MB)**: `totalObsDay × retentionDays × 0.45 KB / 1024`.
- **Dimension 2 — Probe Providers**:
  - **Globalping**: Hourly average `tests/hour` and single-run peak vs. `500/h` (free GitHub token) or `250/h` (unauthenticated).
  - **Self-Hosted Go Fleet**: `¥0 / month` API cost + estimated connections/minute.
  - **BtProbe / TCPTest**: Monthly credit consumption (`primary` + `β × review`), minus user-defined monthly free quota, multiplied by unit price.
- **Traffic Light Alerts**: 🟢 Green (`< 60%`) | 🟡 Yellow (`60%–85%`, actionable tuning advice) | 🔴 Red (`> 85%`, recommends increasing `chunkSize`, enabling `queueSaverMode`, or upgrading to Workers Paid).
- **One-Click Zero-Cost Preset (`ZERO_COST_RECOMMENDED_PRESET`)**: `cfPlan: 'free'`, `24 runs/day` (hourly), `quota_saver`, `chunkSize: 10`, `pollIntervalSec: 15`, `maxPollAttempts: 8`, `retentionDays: 14`, Globalping + Self-Hosted probes (`¥0/month`).
