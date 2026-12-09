# Probe Providers & Self-Hosted Go Agent

[Home](./Home.md) | [简体中文](./Providers-and-Go-Agent-zh.md)

---

## 1. Provider Priority & Capability Matrix

| Priority | Provider (`provider_type`) | Billing Model | Supported Checks | Sync/Async & Result TTL | Best Role in NodeCheck |
| --- | --- | --- | --- | --- | --- |
| **P0 (10)** | **Globalping** (`globalping`) | `free_rate_limited` (`250 tests/h` unauth; **`500 tests/h`** with free GitHub token) | `tcping` (TCP ping + port), `icmp_ping`, `dns` (A/AAAA), IPv6 | Async (2–10s); `listProbes` / `limits` / `GET` are free | Zero-cost overseas backbone & overseas control group. Automatically samples representative probes per group on sync to protect D1 Free writes. |
| **P0 (20)** | **Self-Hosted Fleet** (`self_hosted`) | `self_hosted_zero` (\$0 API fee) | `tcping`, `dns`, **`tls_sni`** (connect IP + custom SNI, REALITY-compatible), IPv6 *(no privileged raw-socket `icmp_ping`)* | **Sync** (`mode: 'sync'`, 0 poll queue messages); batches ≤ 10 targets/POST/agent | Zero-API-cost mainland ISP sentinels & custom-SNI TLS verification on spare VPS / home routers. |
| **P1 (50)** | **BtProbe / 宝塔拨测** (`bt_probe`) | `per_probe_credit` | `tcping`, `icmp_ping`, `dns`, `tls_sni` (`ssl`), IPv6 | Async (~10s poll recommended; **30-min / 1800s result TTL**) | Stable mainland China 3-ISP (`cn_ct`, `cn_cu`, `cn_cm`) verification & cross-border review. Configurable endpoint mapper & custom `baseUrl`. |
| **P2 (80)** | **TCPTest** (`tcptest`) | `per_probe_credit` | `tcping`, `icmp_ping`, `dns`, IPv6 | Async (3600s result TTL) | Secondary commercial provider for failover or cross-verification. |

---

## 2. Two-Stage Orchestration (`quota_saver` vs `full`)

Each check plan defines `stages_config_json` with independent `primary` and `review` provider arrays:

```json
{
  "primary": [
    {
      "providerAccountId": "prv_gp",
      "checkTypes": ["tcping"],
      "probeSelection": { "groups": ["overseas"], "limitPerGroup": 1 }
    },
    {
      "providerAccountId": "prv_sh",
      "checkTypes": ["tcping"],
      "probeSelection": { "groups": ["cn_ct"], "limitPerGroup": 1 }
    }
  ],
  "review": [
    {
      "providerAccountId": "prv_bt",
      "checkTypes": ["tcping", "icmp_ping"],
      "probeSelection": { "groups": ["cn_ct", "cn_cu", "cn_cm"], "limitPerGroup": 1 }
    },
    {
      "providerAccountId": "prv_gp",
      "checkTypes": ["tcping", "dns"],
      "probeSelection": { "groups": ["overseas"], "limitPerGroup": 2 }
    }
  ],
  "enableControlCheckOnFailure": true
}
```

- **`quota_saver` mode**: Runs only the lightweight `primary` sentinels first (e.g., 1 overseas Globalping probe + 1 domestic sentinel). If **every** primary probe succeeds, the node finishes immediately with zero paid review credits spent. If **any** probe group fails, NodeCheck automatically triggers `review` + regional `control` tasks **only for failing nodes**.
- **`full` mode**: Merges `primary` and `review` into a single parallel stage; still appends lightweight deduplicated regional `control` checks only when failures occur and `enableControlCheckOnFailure` is `true`.

---

## 3. Self-Hosted Lightweight Go Probe Agent (`packages/probe-agent`)

`packages/probe-agent` is a zero-dependency Go 1.24 HTTP service (< 15 MB RAM) that turns any VPS, home router, or free-tier VM into a \$0 probe node managed as a fleet under one `self_hosted` provider account.

### Environment Variables

| Variable | Default | Required | Description |
| --- | --- | --- | --- |
| `AGENT_SECRET` | *(empty)* | **Yes** | Shared HMAC-SHA256 secret (≥ 8 chars; must match the secret registered in NodeCheck Settings) |
| `LISTEN_ADDR` | `:8088` | No | HTTP bind address |
| `AGENT_CODE` | `self-hosted-1` | No | Unique probe code reported in observations |
| `AGENT_GROUP` | `overseas` | No | Probe group: `cn_ct`, `cn_cu`, `cn_cm`, `overseas`, or `other` |
| `AGENT_LABEL` | `= AGENT_CODE` | No | Human-readable label shown in the Web UI |

### Deploy with Docker

```bash
cd packages/probe-agent
docker build -t nodecheck-probe-agent .

docker run -d \
  --name nodecheck-agent-sh-ct \
  --restart unless-stopped \
  -p 127.0.0.1:8088:8088 \
  -e AGENT_SECRET="$(openssl rand -hex 24)" \
  -e AGENT_CODE="sh-ct-01" \
  -e AGENT_GROUP="cn_ct" \
  -e AGENT_LABEL="Shanghai China Telecom" \
  nodecheck-probe-agent
```

### Build & Run Native Binary

```bash
cd packages/probe-agent
CGO_ENABLED=0 go build -ldflags="-s -w" -o probe-agent .
AGENT_SECRET="your-strong-hmac-secret" AGENT_GROUP="cn_ct" AGENT_CODE="sh-ct-01" ./probe-agent
```

> Expose the agent over HTTPS via Caddy, Nginx, or **Cloudflare Tunnel** (`cloudflared`), then register its public HTTPS URL and `AGENT_SECRET` under **Settings → Self-Hosted Probe Agents**.

### Agent HTTP Protocol & Hardening

- **`GET /v1/health`** → `{ "ok": true, "code": "...", "group": "..." }`
- **`POST /v1/probe`** → Accepts `{ "targets": [...] }` (max **10 targets**, **64 KB** body cap, per-target timeout capped at **5s**).
- **HMAC Replay Guard**: Requires `X-NC-Timestamp` (Unix seconds, within **±60s**), `X-NC-Nonce`, and `X-NC-Signature = hex(HMAC-SHA256(AGENT_SECRET, "<timestamp>.<nonce>.<body>"))`.
- **Egress SSRF Protection**: Resolves hostnames and blocks loopback (`127.0.0.0/8`, `::1`), RFC1918 private networks, link-local/metadata (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`), ULA (`fc00::/7`), and multicast addresses before dialing.
- **Supported Check Types**: `tcping`, `dns`, and `tls_sni` (dials `connect_ip:port` with `ServerName: targetSni` and `InsecureSkipVerify: true` for REALITY/self-signed certs, returning peer certificate subject). `icmp_ping` honestly returns `probe_error` because raw ICMP sockets require root/`CAP_NET_RAW`.

---

## 4. Error Classification, Circuit Breaker & Anti-Duplicate-Billing

All providers normalize errors into 6 machine codes: `TARGET_UNREACHABLE`, `PROBE_UNAVAILABLE`, `PROVIDER_RATE_LIMITED`, `PROVIDER_QUOTA_EXHAUSTED`, `PROVIDER_OUTAGE`, and `SUBMIT_TIMEOUT_UNCERTAIN`.

- **Anti-Duplicate Billing**: Credit-billed (`per_probe_credit`) adapters without `supportsIdempotencyKey` are **pre-marked** before submission and NEVER blind-retried on `SUBMIT_TIMEOUT_UNCERTAIN`.
- **Automatic Pause & Recovery (`provider_accounts`)**:
  - `daily_budget`: Triggered when `used_today_credits >= daily_budget_credits` → automatically resumes at next **UTC 00:00** (and resets daily usage counter).
  - `circuit_open`: Triggered after **5 consecutive non-target API errors** → pauses for **15 minutes**, then auto-resumes for half-open probing.
  - `quota_exhausted`: Triggered on upstream HTTP 402 / quota exhaustion → stays paused indefinitely (`paused_until = NULL`) until the operator clicks **Resume** or quota refresh detects positive balance.
