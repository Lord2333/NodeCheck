# Deterministic 6-State Verdict Engine & Multi-Format Import

[Home](./Home.md) | [简体中文](./Verdict-Engine-and-Import-zh.md)

---

## 1. Deterministic 6-State Verdict Engine (`rule_version = "v1.0"`)

Implemented as a pure, fully unit-tested function `evaluateNodeVerdict()` in `apps/worker/src/engine/verdict.ts`.

### Evaluation Priority (`S0 → S5`)

```mermaid
flowchart TD
    IN["Raw Observations + Control Health Map + Prev (node, plan) State"] --> F["Filter out probe_error & failed-(provider, group) control observations"]
    F --> S0{"S0: probe_capability ==<br/>udp_unsupported?"}
    S0 -->|Yes| R0["unsupported_protocol<br/>(暂不支持)"]
    S0 -->|No| S1{"S1: valid TCP probes<br/>< minValidProbes (2)?"}
    S1 -->|Yes| R1["check_error_indeterminate<br/>(检测异常/无法判断)<br/>Preserve hysteresis streaks"]
    S1 -->|No| S2{"S2: overall TCP success<br/>≤ 20%?"}
    S2 -->|Yes| R2["endpoint_unreachable<br/>(端点连接失败)"]
    S2 -->|No| S3{"S3: overseas group_ok AND<br/>≥ 2 CN ISPs group_failed AND<br/>failed CN control targets OK?"}
    S3 -->|Yes| R3["suspected_cross_border_restricted<br/>(疑似跨境访问受限)"]
    S3 -->|No| S4{"S4: any group_failed OR<br/>overall TCP < 80% OR<br/>IPv4/IPv6 single-stack failure?"}
    S4 -->|Yes| R4["partial_degraded<br/>(部分线路异常)"]
    S4 -->|No| R5["healthy<br/>(正常)"]
    R2 & R3 & R4 & R5 --> HYST["Per-(node_id, plan_id) Hysteresis<br/>Fail: 2 rounds · Recover: 2 rounds<br/>Severity upgrade: immediate"]
    HYST --> ROLLUP["Global Rollup → node_current_states<br/>(Highest Severity Across Active Plans)"]
```

### Default Thresholds

| Threshold Parameter | Default | Range | Meaning |
| --- | --- | --- | --- |
| `failConfirmRounds` | `2` | `1–10` | Consecutive abnormal rounds before confirming an incident |
| `recoverConfirmRounds` | `2` | `1–10` | Consecutive healthy rounds before confirming recovery |
| `minValidProbes` | `2` | `1–20` | Minimum valid TCP observations required (below → `check_error_indeterminate`) |
| `tcpMinSuccessRatePct` | `80` | `1–100` | Overall TCP success rate below this triggers `partial_degraded` |
| `tcpUnreachableMaxSuccessRatePct` | `20` | `0–99` | Overall TCP success rate at or below this triggers `endpoint_unreachable` |
| `groupMinSuccessRatePct` | `50` | `1–100` | Per-group threshold separating `group_ok` from `group_failed` |
| `crossBorderMinFailedCnIsps` | `2` | `1–3` | Minimum distinct failed CN ISPs (`cn_ct`, `cn_cu`, `cn_cm`) with healthy domestic controls |

### Regional Controls, Dual-Stack & Hysteresis

- **Zone-Aware Control Targets**: Mainland China probes validate against domestic high-availability targets (`223.5.5.5:443`, `119.29.29.29:443`), while overseas probes validate against global targets (`1.1.1.1:443`, `8.8.8.8:443`). A control failure discards **only** observations belonging to that specific `(provider_account_id, probe_group)`.
- **Single-Region Honesty**: If a plan configures only domestic probes (no overseas control group) and all domestic probes fail, NodeCheck outputs `endpoint_unreachable` with an explicit note explaining that cross-border restriction cannot be differentiated without overseas probes.
- **Dual-Stack IPv4 / IPv6 Split**: Observations are tracked separately by `ip_version`. If both IPv4 and IPv6 were probed and one stack fails while the other succeeds, the node is marked `partial_degraded` with explicit IPv4/IPv6 breakdown.
- **Auxiliary Diagnostics**: `icmp_ping` 100% timeout on a TCP-healthy node appends an informational note (*possible ICMP block*) without changing health. `dns` and `tls_sni` failures append structured diagnostic warnings without overriding TCP health.
- **Independent Plan Hysteresis & Global Severity Rollup**: Hysteresis counters live in `node_plan_states (node_id, plan_id)` so a fast overseas-only plan never resets a slower CN+overseas plan's failure streak. `node_current_states` stores the highest-severity status across enabled plans:
  `endpoint_unreachable (60) > suspected_cross_border_restricted (50) > partial_degraded (40) > healthy (30) > check_error_indeterminate (20) > unsupported_protocol (10)`.

---

## 2. Multi-Format Credential-Free Import & Subscription Sync

| Format | Examples / Schemes | Credential Stripping | UDP Detection |
| --- | --- | --- | --- |
| **Share URIs** | `ss://`, `vmess://` (Base64 JSON), `vless://`, `trojan://` | Strips userinfo, `id`/UUID, password | TCP supported |
| **UDP Share URIs** | `hysteria2://`, `hy2://`, `hysteria://`, `tuic://`, `wg://`, `wireguard://` | Strips auth/keys | Tagged `udp_unsupported` |
| **Base64 Lists** | Standard & URL-safe unpadded Base64 URI lists | Decodes & strips per URI | Auto-detected |
| **Clash / Mihomo YAML** | Flow (`- {name: ..., server: ..., port: ...}`) & block syntax | Allowlist extraction only (`name`, `type`, `server`, `port`, `sni`/`servername`/`peer`) | `hysteria*` / `tuic` / `wireguard` → `udp_unsupported` |
| **sing-box JSON** | `outbounds[]` array | Strips `uuid`, `password`, `private_key`, `auth_str` | Auto-detected |
| **Manual Lines** | `host:port`, `host:port:sni`, `[2001:db8::1]:443:sni` | N/A | TCP supported |

### Key Engineering Protections

- **Dual Parsing Paths**: Browser imports run full safe YAML/JSON/URI parsing (`parseNodeInputBrowser`) client-side so secrets never leave the browser. Remote subscription syncs on the Worker run `parseSubscriptionWorker()` with a **zero-allocation streaming Clash `proxies:` line extractor** that stops immediately once `proxies:` ends — skipping 10,000+ `rules:` lines in O(1) (~1–3 ms CPU) to prevent Cloudflare Workers Free `1102` CPU limit crashes.
- **Remote Sync Safety Guards**: Enforces `512 KB` streamed byte cap, `8s` timeout, max `3` redirects with per-hop SSRF validation, `SHA-256` content-hash short-circuiting, YAML anchor detection (`skipped_too_large` instead of corrupting nodes), and non-empty 0-node anti-wipe protection.
- **Deduplication & Multi-Subscription Ownership**:
  - `endpoint_key = lower(host):port` — reuses a single TCPing across multiple nodes sharing the same `host:port` in one batch.
  - `identity_key = endpoint_key|lower(sni)|transport_family` — uniquely identifies each node.
  - `subscription_nodes` tracks many-to-many ownership; a node is soft-marked `removed_from_source` only when **all** owning subscriptions drop it (and `source_type = 'subscription'`). User edits recorded in `manual_override_json` are never overwritten by subscription refreshes.
