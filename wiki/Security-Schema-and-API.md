# Security Architecture, 23-Table D1 Schema & REST API Reference

[Home](./Home.md) | [简体中文](./Security-Schema-and-API-zh.md)

---

## 1. Security & Privacy Architecture

- **Password Hashing & Brute-Force Lockout**: Bootstraps via `INIT_ADMIN_PASSWORD` Worker Secret; upon rotation, stores WebCrypto `PBKDF2-SHA256` (16-byte random salt, `100,000` iterations, constant-time verification). D1 `login_rate_limits` locks an IP for **15 minutes** after **5 failed attempts** within 15 minutes.
- **Session & CSRF Protection**: 256-bit random token issued in `nc_session` (`HttpOnly; Secure; SameSite=Lax`, 7-day TTL); only its `SHA-256` hash is stored in `admin_sessions`. Changing the password immediately purges **all** active sessions. Every `POST`/`PUT`/`PATCH`/`DELETE` request (except `/api/v1/system/cron-webhook`) enforces `X-NC-CSRF: 1` plus same-origin `Origin` header validation.
- **Authenticated Encryption at Rest**: All sensitive columns (`provider_accounts.credentials_encrypted`, `self_hosted_agents.secret_encrypted`, `subscriptions.url_encrypted`, `notification_channels.config_encrypted`) use **AES-256-GCM** with `APP_MASTER_KEY`, a fresh 96-bit IV, version prefix (`v1:`), and record-scoped AAD (`<table>:<id>:<column>`) to prevent cross-row ciphertext swapping. APIs return masked values only, and backup exports (`GET /api/v1/settings/backup/export`) deliberately omit all secrets.
- **Cloudflare Access JWT Verification**: Validates the signed `Cf-Access-Jwt-Assertion` RS256 JWT against `https://<teamDomain>/cdn-cgi/access/certs` (10-minute JWKS cache), verifying `aud`, `iss`, `exp`, `nbf`, and optional email allowlist — **never** trusting spoofable plaintext headers. Supports `off`, `dual_layer`, and `sso_bypass`.
- **SSRF & Secret Redaction**: `assertSafePublicUrl()` and `safeFetchWithRedirects()` block non-HTTP(S) schemes, URL credentials, `localhost`/`.local`/`.internal`/`metadata.google.internal`, numeric IP literals, private/loopback/link-local/CGNAT IPv4, IPv6 ULA/link-local/IPv4-mapped IPv6 (`::ffff:127.0.0.1`), and every redirect hop. `createLogger()` emits structured JSON after stripping `Authorization`, tokens, keys, Telegram `/bot<id>:<token>`, and sensitive query parameters.

---

## 2. Database Schema Overview (23 D1 Tables)

Defined in [`migrations/0001_init.sql`](../migrations/0001_init.sql) and mirrored in [`apps/worker/src/db/schema.ts`](../apps/worker/src/db/schema.ts):

| Domain | Tables | Retention & Indexing Highlights |
| --- | --- | --- |
| **Settings & Security (4)** | `app_settings`, `admin_sessions`, `login_rate_limits`, `audit_logs` | Sessions/rate limits purged daily; `audit_logs` 90d |
| **Nodes & Subscriptions (3)** | `subscriptions`, `nodes`, `subscription_nodes` | `nodes.identity_key` UNIQUE; `endpoint_key` indexed for batch reuse; M:N subscription tracking |
| **Probe Providers (3)** | `provider_accounts`, `self_hosted_agents`, `probe_catalog_cache` | Budget/circuit state on `provider_accounts`; encrypted per-agent HMAC secrets |
| **Scheduling & Execution (4)** | `check_plans`, `check_batches`, `check_tasks`, `probe_observations` | `UNIQUE(plan_id, scheduled_for_utc)`; `idempotency_key` UNIQUE; **≤ 2 indexes** on `check_tasks` & `probe_observations` (14d default) |
| **Verdicts & History (4)** | `node_plan_states`, `node_current_states`, `node_batch_summaries`, `node_daily_stats` | Current/plan states permanent; summaries 90d; daily rollups 365d |
| **Notifications & Reliability (5)** | `notification_channels`, `notification_policies`, `outbox_events`, `notification_logs`, `dlq_messages` | Transactional `outbox_events` (`dedup_key` UNIQUE); processed outbox/DLQ 7d; logs 90d |

---

## 3. REST API Reference (`/api/v1/*`)

All responses use a unified JSON envelope: `{ "ok": true, "data": ... }` or `{ "ok": false, "error": { "code": "...", "message": "...", "details"?: ... } }`.
All mutating routes (`POST` / `PUT` / `PATCH` / `DELETE`) require header **`X-NC-CSRF: 1`** and same-origin `Origin` (except `/api/v1/system/cron-webhook`). Protected routes require a valid `nc_session` cookie (and/or Cloudflare Access JWT when enabled).

| Group | Method & Path | Auth | Description |
| --- | --- | --- | --- |
| **System** | `GET /api/v1/health` | Public | Health check (`{ status: "ok", service: "nodecheck", ts }`) |
| | `POST /api/v1/system/tick` | Admin | Manually execute one scheduler minute tick |
| | `POST /api/v1/system/cron-webhook` | `X-Cron-Secret` | External Cron fallback trigger (`CRON_SECRET`) |
| **Auth** | `POST /api/v1/auth/login` | Public | Verify password (rate-limited), issue `nc_session` cookie |
| | `POST /api/v1/auth/logout` | Public | Revoke current session & clear cookie |
| | `GET /api/v1/auth/me` | Public | Inspect authentication state / Cloudflare Access mode |
| | `POST /api/v1/auth/password` | Admin | Rotate admin password (PBKDF2-100k) & revoke all sessions |
| **Dashboard** | `GET /api/v1/dashboard/summary` | Admin | 6-state counts, abnormal nodes, provider budgets, recent batches, DLQ count, live quota estimate |
| **Nodes** | `GET /api/v1/nodes` | Admin | List nodes with current status (`?status=&group=&q=`) |
| | `POST /api/v1/nodes` | Admin | Create single node (`409` on duplicate `identity_key`) |
| | `POST /api/v1/nodes/import` | Admin | Bulk import clean pre-parsed `endpoints[]` (or `rawText` ≤ 512 KB) |
| | `PATCH /api/v1/nodes/:id` | Admin | Update node metadata (tracks `manual_override_json`) |
| | `DELETE /api/v1/nodes/:id` | Admin | Delete node and cascading state |
| | `GET /api/v1/nodes/:id/history` | Admin | Current state, evidence summary, recent observations & 30-round trend |
| | `POST /api/v1/nodes/:id/check-now` | Admin | Instant single-node diagnostic (`mutateHysteresis`, `sendNotifications`, `runInline`) |
| **Subscriptions** | `GET /api/v1/subscriptions` | Admin | List subscriptions with masked URLs & sync status |
| | `POST /api/v1/subscriptions` | Admin | Add encrypted remote subscription URL (SSRF-checked) |
| | `PATCH /api/v1/subscriptions/:id` | Admin | Update name, URL, interval, or enabled flag |
| | `DELETE /api/v1/subscriptions/:id` | Admin | Remove subscription source |
| | `POST /api/v1/subscriptions/:id/sync` | Admin | Trigger immediate streaming sync (512 KB cap, SHA-256 short-circuit) |
| **Check Plans** | `GET /api/v1/plans` | Admin | List all check plans |
| | `POST /api/v1/plans/preview-cron` | Admin | Preview next `count` trigger timestamps in given IANA timezone |
| | `POST /api/v1/plans` | Admin | Create multi-stage check plan |
| | `PATCH /api/v1/plans/:id` | Admin | Update plan schedule, stages, polling, or thresholds |
| | `DELETE /api/v1/plans/:id` | Admin | Delete check plan |
| | `POST /api/v1/plans/:id/run-now` | Admin | Trigger immediate manual batch for plan |
| **Batches & DLQ** | `GET /api/v1/batches` | Admin | List recent check batches (`?limit=30`, max 100) |
| | `GET /api/v1/batches/:id` | Admin | Batch details, tasks, per-node summaries & per-probe observations |
| | `GET /api/v1/dlq` | Admin | List dead-letter queue records |
| | `POST /api/v1/dlq/:id/replay` | Admin | Safe replay (`queue_notify` / non-finalized finalize; `409` for submit/poll) |
| | `POST /api/v1/dlq/:id/dismiss` | Admin | Mark DLQ message dismissed |
| **Providers** | `GET /api/v1/providers` | Admin | List probe providers (masked secrets, budgets, last quota) |
| | `POST /api/v1/providers` | Admin | Create provider account (`globalping` / `self_hosted` / `bt_probe` / `tcptest`) |
| | `PATCH /api/v1/providers/:id` | Admin | Update provider settings, credentials, or daily budget |
| | `DELETE /api/v1/providers/:id` | Admin | Delete provider account |
| | `POST /api/v1/providers/:id/resume` | Admin | Clear `pause_reason` & error counter |
| | `POST /api/v1/providers/:id/test` | Admin | Verify connectivity & refresh upstream quota snapshot |
| | `POST /api/v1/providers/:id/sync-probes` | Admin | Sync representative probe directory into `probe_catalog_cache` |
| | `GET /api/v1/providers/:id/probes` | Admin | List cached probes for provider |
| | `GET/POST/DELETE /api/v1/providers/:id/agents[/:agentId]` | Admin | Manage self-hosted Go `probe-agent` fleet entries |
| **Notifications** | `GET/POST/DELETE /api/v1/notifications/channels[/:id]` | Admin | Manage AES-256-GCM encrypted notification channels |
| | `POST /api/v1/notifications/channels/:id/test` | Admin | Send live test message through channel |
| | `GET/POST/DELETE /api/v1/notifications/policies[/:id]` | Admin | Manage 3D notification policies |
| | `GET /api/v1/notifications/logs` | Admin | View recent sent/failed/suppressed notification logs |
| **Settings** | `GET /api/v1/settings` | Admin | Read `runtime`, `costModel`, `cfAccess`, and `zeroCostPreset` |
| | `PATCH /api/v1/settings` | Admin | Update runtime defaults, cost model, or Cloudflare Access config |
| | `POST /api/v1/settings/cost-estimate` | Admin | Compute live dual-dimension cost & quota estimate |
| | `GET /api/v1/settings/backup/export` | Admin | Export sanitized JSON backup (all secrets excluded) |
| | `POST /api/v1/settings/backup/import` | Admin | Restore validated `runtime` / `cost_model` / `cf_access` settings |

---

## 4. Bindings & Secrets Reference

| Name | Kind | Required | Purpose |
| --- | --- | --- | --- |
| `DB` | D1 Binding | **Yes** | Primary 23-table SQLite database (`nodecheck-db`) |
| `CHECK_QUEUE` | Queue Binding | **Yes** | Primary async orchestration queue (`nodecheck-check-queue`, DLQ `nodecheck-dlq`) |
| `ASSETS` | Static Assets | **Yes** | Serves built React SPA from `apps/web/dist` (`run_worker_first: ["/api/*"]`) |
| `APP_MASTER_KEY` | Worker Secret | **Yes** | 32-byte Base64 key for AES-256-GCM field encryption |
| `INIT_ADMIN_PASSWORD` | Worker Secret | **Yes** | Initial bootstrap password (superseded once rotated in UI) |
| `CRON_SECRET` | Worker Secret | Optional | Enables external `POST /api/v1/system/cron-webhook` trigger (`X-Cron-Secret`) |
| `ARCHIVE_BUCKET` | R2 Binding | Optional | Archives expired `probe_observations` to `observations/<date>-<ts>.json` before UTC 03:00 cleanup |
| `SEND_EMAIL` | Email Binding | Optional | Enables native Cloudflare Email Service channel (`email_cf`) |
