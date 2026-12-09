# 拨测供应商适配与自建 Go 探针集群

[Wiki 首页](./Home.md) | [English](./Providers-and-Go-Agent.md)

---

## 1. 探针优先级与能力矩阵

| 优先级 | 适配器（`provider_type`） | 计费模型 | 支持的检测类型 | 同步/异步与结果留存 | 在 NodeCheck 中的定位 |
| --- | --- | --- | --- | --- | --- |
| **P0 (10)** | **Globalping** (`globalping`) | `free_rate_limited`（未认证 `250 tests/h`；免费 GitHub Token **`500 tests/h`**） | `tcping`（TCP Ping + 端口）、`icmp_ping`、`dns`（A/AAAA）、IPv6 | 异步（2–10s 完成）；查探针/查限额/查结果不扣额度 | **零成本海外主力与海外对照组**；同步探针目录时自动按分组抽样代表节点，保护 D1 Free 日写限额。 |
| **P0 (20)** | **自建轻量探针集群** (`self_hosted`) | `self_hosted_zero`（\$0 API 费） | `tcping`、`dns`、**`tls_sni`**（连接指定 IP + 独立 SNI，兼容 REALITY）、IPv6 *（不支持需特权裸套接字的 `icmp_ping`）* | **同步返回**（`mode: 'sync'`，零轮询队列开销）；单台 Agent 每次 HTTP POST 批量带 ≤ 10 目标 | **零 API 费的终极补齐**：用闲置 VPS / 软路由补足大陆三网哨兵与独立 SNI 握手诊断，1 个账号统筹多台 Agent。 |
| **P1 (50)** | **宝塔拨测** (`bt_probe`) | `per_probe_credit`（按有效探针扣额） | `tcping`、`icmp_ping`、`dns`、`tls_sni` (`ssl`)、IPv6 | 异步（建议 ≥10s 轮询；**结果保留 30 分钟 / 1800s**） | **大陆三网稳定线路监测与跨境异常复核**；支持自定义 `baseUrl` 与端点路径映射 `mapper`。 |
| **P2 (80)** | **TCPTest** (`tcptest`) | `per_probe_credit` | `tcping`、`icmp_ping`、`dns`、IPv6 | 异步（结果保留 3600s） | 第二商业托管拨测源，可用于熔断备援或双源交叉复核。 |

---

## 2. 两阶段编排（`quota_saver` 省额模式 vs `full` 全量模式）

检测计划的 `stages_config_json` 支持在 `primary` 与 `review` 两阶段分别挂接多个供应商条目：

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

- **`quota_saver`（省额两阶段）**：先仅执行轻量 `primary` 哨兵（如 1 个海外 Globalping + 1 个大陆哨兵）。若初筛全通过则直接结案，零付费消耗；**只要任一探针组失败**，自动仅针对该异常节点拉起 `review` 大陆三网复核 + 分区对照目标验证。
- **`full`（全量并行）**：合并 `primary` 与 `review` 一次并行探测；仅当本轮出现失败节点且开启 `enableControlCheckOnFailure` 时，才按失败的 `(provider_account_id, probe_group)` 去重追加轻量对照验证。

---

## 3. 自建轻量 Go 探针集群（`packages/probe-agent`）

`packages/probe-agent` 是零外部依赖的 Go 1.24 HTTP 探针服务（常驻内存 < 15 MB），可部署在任意 VPS、家庭软路由或免费云机上。

### 环境变量配置

| 环境变量 | 默认值 | 必填 | 说明 |
| --- | --- | --- | --- |
| `AGENT_SECRET` | *（空）* | **是** | HMAC-SHA256 共享密钥（≥ 8 位，需与 NodeCheck 设置页填写一致） |
| `LISTEN_ADDR` | `:8088` | 否 | HTTP 监听地址 |
| `AGENT_CODE` | `self-hosted-1` | 否 | 上报观测中标识该探针的唯一编码 |
| `AGENT_GROUP` | `overseas` | 否 | 所属探针分组：`cn_ct`、`cn_cu`、`cn_cm`、`overseas`、`other` |
| `AGENT_LABEL` | 同 `AGENT_CODE` | 否 | Web 控制台展示的中文/友好名称 |

### 使用 Docker 部署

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
  -e AGENT_LABEL="上海电信 Agent" \
  nodecheck-probe-agent
```

### 编译原生单二进制运行

```bash
cd packages/probe-agent
CGO_ENABLED=0 go build -ldflags="-s -w" -o probe-agent .
AGENT_SECRET="your-strong-hmac-secret" AGENT_GROUP="cn_ct" AGENT_CODE="sh-ct-01" ./probe-agent
```

> 建议通过 Caddy、Nginx 或 **Cloudflare Tunnel (`cloudflared`)** 以 HTTPS 暴露该服务，然后在控制台 **设置 → 自建探针节点** 填写公网 HTTPS 地址与 `AGENT_SECRET` 完成注册。

### 协议与安全边界

- **`GET /v1/health`** → 返回 `{ "ok": true, "code": "...", "group": "..." }`。
- **`POST /v1/probe`** → 接收 `{ "targets": [...] }`（单次最多 **10 个目标**、请求体上限 **64 KB**、单目标超时上限 **5s**）。
- **HMAC 防重放鉴权**：校验 `X-NC-Timestamp`（Unix 秒，拒绝超过 **±60s** 偏差）、`X-NC-Nonce` 与 `X-NC-Signature = hex(HMAC-SHA256(AGENT_SECRET, "<timestamp>.<nonce>.<body>"))`。
- **出站 SSRF 防护**：拨测前解析并拦截环回（`127.0.0.0/8`、`::1`）、RFC1918 私网、链路本地/元数据（`169.254.0.0/16`、`fe80::/10`）、CGNAT（`100.64.0.0/10`）、IPv6 ULA（`fc00::/7`）与组播地址。
- **检测能力说明**：原生支持 `tcping`、`dns` 与 `tls_sni`（拨号 `connect_ip:port` 时发送独立 `ServerName: targetSni`，设置 `InsecureSkipVerify: true` 兼容 REALITY/自签证书并返回证书 Subject）；`icmp_ping` 因需 root/`CAP_NET_RAW` 裸套接字权限会诚实返回 `probe_error` 提示改用 `tcping`/`dns`。

---

## 4. 统一错误分类、熔断器与防重复扣费机制

所有适配器将上游错误规范化为 6 类错误码：`TARGET_UNREACHABLE`、`PROBE_UNAVAILABLE`、`PROVIDER_RATE_LIMITED`、`PROVIDER_QUOTA_EXHAUSTED`、`PROVIDER_OUTAGE`、`SUBMIT_TIMEOUT_UNCERTAIN`。

- **防重复扣费铁律**：对 `billingModel === 'per_probe_credit'` 且不支持幂等键的供应商，在提交前预标状态并在遇到 `SUBMIT_TIMEOUT_UNCERTAIN` 时**严禁盲目重试**。
- **自动暂停与恢复（`provider_accounts`）**：
  - `daily_budget`：达到本地 `daily_budget_credits` 后暂停，**次日 UTC 00:00 自动恢复并清零日计数**。
  - `circuit_open`：连续出现 **5 次非目标类 API 错误**触发熔断，暂停 **15 分钟**后自动恢复半开探测。
  - `quota_exhausted`：上游返回 HTTP 402 或余额不足时持续暂停（`paused_until = NULL`），直到管理员手动点击**恢复启用**或查额刷新确认余额转正。
