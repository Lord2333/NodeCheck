# Scheduler, Chunked Queues, Safe DLQ & Notifications

[Home](./Home.md) | [简体中文](./Scheduler-Queues-and-Notifications-zh.md)

---

## 1. In-App Scheduler, Chunked Queues & Maintenance

### Minute Cron Loop (`apps/worker/src/scheduler/tick.ts`)

1. **Auto-Resume & Daily Reset**: Resumes expired `daily_budget` and `circuit_open` providers; resets `used_today_credits` on UTC midnight rollover.
2. **Due Plan Evaluation**: Evaluates enabled `check_plans` with an IANA timezone-aware 5-field Cron parser (`overlap_policy = 'skip'`, `missed_run_policy = 'coalesce_once'` backed by `UNIQUE(plan_id, scheduled_for_utc)` to prevent catch-up storms after outages or DST transitions).
3. **Transactional Outbox Dispatch**: Sends up to 25 pending `outbox_events` to `CHECK_QUEUE` (supporting `delaySeconds`).
4. **Queue-Saver Polling**: Advances up to 30 due `polling` tasks strictly belonging to `queueSaverMode = true` batches.
5. **Deadline Enforcement**: Force-finalizes batches past `deadline_at` as `partial_completed`.
6. **Bounded Subscription Sync**: Syncs at most **2** due enabled subscriptions per minute tick.
7. **Daily Maintenance (UTC 03:00)**: Rolls up yesterday's `node_batch_summaries` into `node_daily_stats`, optionally archives expired `probe_observations` as JSON to R2 (`ARCHIVE_BUCKET`), and deletes expired rows in `LIMIT 2000` batches (plus expired `admin_sessions` and stale `login_rate_limits`).

### Queue Consumer State Machine (`apps/worker/src/queue/`)

- **`queue_submit_chunk`**: Claims 45s lease → submits with concurrency ≤ 4 → stores immediate observations for sync self-hosted probes or schedules delayed `queue_poll_chunk` for async providers.
- **`queue_poll_chunk`**: Polls upstream results before TTL expiry → re-enqueues with `delaySeconds = pollIntervalSec` until terminal or `maxPollAttempts`/`deadline_at` → atomically triggers `queue_finalize_batch`.
- **`queue_finalize_batch`**: Transitions `quota_saver` failing nodes into `review` + regional `control`, or runs `evaluateNodeVerdict()` → updates `node_plan_states` (only when `mutate_hysteresis = 1`) & `node_current_states` → inserts `node_batch_summaries` → enqueues filtered `queue_notify` messages.
- **`queue_notify`**: Delivers via channel adapter and records `notification_logs`.

### Manual Check Semantics & Immutable Batch DLQ Replay

- **Single-node check (`POST /api/v1/nodes/:id/check-now`)**: Defaults to `mutateHysteresis: false`, `sendNotifications: false`, and supports `runInline: true` for instant UI diagnosis without corrupting scheduled plan streaks.
- **Plan manual run (`POST /api/v1/plans/:id/run-now`)**: Defaults to `mutateHysteresis: true`, `sendNotifications: false`.
- **Safe DLQ Replay (`CHECK_DLQ` → `dlq_messages`)**:
  - `queue_notify`: Safely replayable via `POST /api/v1/dlq/:id/replay`.
  - `queue_finalize_batch`: Replayable **only** if the batch is not yet finalized.
  - `queue_submit_chunk` / `queue_poll_chunk`: Strictly rejected with HTTP `409 IMMUTABLE_BATCH` to prevent expired-task errors or duplicate billing.

---

## 2. Multi-Dimension Notification Engine

Policies separate notification behavior into three orthogonal dimensions:

| Dimension | Options | Behavior |
| --- | --- | --- |
| **1. Content (`contentMode`)** | `abnormal_only` \| `all_nodes` | `abnormal_only` stays completely silent when all nodes are healthy (explicitly explained in UI) |
| **2. Aggregation (`aggregationMode`)** | `batch_summary` \| `per_node` | Send one combined digest per batch or individual alerts per node |
| **3. Trigger (`triggerMode`)** | `every_run` \| `state_change_only` \| `incident_and_recovery` | Control whether steady states, any status change, or healthy↔abnormal transitions fire |

### Anti-Noise Guarantees

- **Per-Node Cooldown** (`cooldownMin`, default `60`): Tracked per `(channel_id, node_id)` **even inside `batch_summary`**, so an already-notified broken node never silences a newly failing node in the same batch. Recovery alerts bypass cooldown.
- **Timezone-Aware Quiet Hours**: Supports overnight spans (e.g., `23:00 → 08:00` in `Asia/Shanghai`), recording `suppressed_quiet` in `notification_logs`.
- **Indeterminate Isolation**: `check_error_indeterminate` and `unsupported_protocol` never trigger failure alerts.

### Supported Notification Channels (9 Built-In)

| Channel (`channel_type`) | Required Config Fields | Built-In Highlights |
| --- | --- | --- |
| `telegram` | `botToken`, `chatId` | Auto-splits messages at 4,096 characters; `disable_web_page_preview: true` |
| `feishu` | `webhookUrl`, optional `secret` | Optional HMAC-SHA256 timestamp signing; SSRF & redirect-block guarded |
| `wecom` | `webhookUrl` | UTF-8 byte-accurate splitting at 4,096 bytes; SSRF & redirect-block guarded |
| `pushplus` | `token`, optional `topic` | HTML line-break formatting via `pushplus.plus/send` |
| `email_resend` | `apiKey`, `from`, `to` | HTTPS delivery via Resend API |
| `email_brevo` | `apiKey`, `from`, `to` | HTTPS delivery via Brevo v3 SMTP API |
| `email_cf` | `from`, `to` (+ Worker `SEND_EMAIL` binding) | Native Cloudflare Email Service sending |
| `webhook` | `url`, optional `method`, `headers`, `bodyTemplate` | Safe `{{title}}` / `{{body}}` / `{{alertType}}` / `{{timestamp}}` substitution + SSRF guard |
| `apprise` | `url`, `urls`, optional `tag` | Connects to self-hosted Apprise API for 90+ long-tail channels |
