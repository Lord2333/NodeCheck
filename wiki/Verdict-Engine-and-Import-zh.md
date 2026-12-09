# 确定性 6 态判定引擎与多格式导入

[Wiki 首页](./Home.md) | [English](./Verdict-Engine-and-Import.md)

---

## 1. 确定性 6 态判定引擎（`rule_version = v1.0`）

核心判定逻辑为纯函数 `evaluateNodeVerdict()`（`apps/worker/src/engine/verdict.ts`），确保同一输入永远产出确定性、可解释的结论。

### 优先级状态机（`S0 → S5`）

```mermaid
flowchart TD
    IN["本轮观测集合 + 分区对照健康表 + 上一轮 (node, plan) 状态"] --> F["剔除 probe_error 及对照失败的 (provider, group) 观测"]
    F --> S0{"S0: probe_capability ==<br/>udp_unsupported？"}
    S0 -->|是| R0["unsupported_protocol<br/>（暂不支持）"]
    S0 -->|否| S1{"S1: 有效 TCP 探针数<br/>< minValidProbes (2)？"}
    S1 -->|是| R1["check_error_indeterminate<br/>（检测异常/无法判断）<br/>保留滞回计数且不触发故障告警"]
    S1 -->|否| S2{"S2: 有效 TCP 总成功率<br/>≤ 20%？"}
    S2 -->|是| R2["endpoint_unreachable<br/>（端点连接失败）"]
    S2 -->|否| S3{"S3: overseas 组 group_ok 且<br/>大陆三网 ≥ 2 网 group_failed 且<br/>对应国内对照目标均正常？"}
    S3 -->|是| R3["suspected_cross_border_restricted<br/>（疑似跨境访问受限）"]
    S3 -->|否| S4{"S4: 存在任意 group_failed 或<br/>总成功率 < 80% 或<br/>IPv4/IPv6 单栈失败？"}
    S4 -->|是| R4["partial_degraded<br/>（部分线路异常）"]
    S4 -->|否| R5["healthy<br/>（正常）"]
    R2 & R3 & R4 & R5 --> HYST["按 (node_id, plan_id) 独立滞回<br/>连续 2 轮确认异常 / 连续 2 轮确认恢复<br/>异常严重度升级立即生效"]
    HYST --> ROLLUP["全局汇总至 node_current_states<br/>（取关联启用计划中的最高严重度）"]
```

### 默认阈值参数

| 阈值参数 | 默认值 | 允许范围 | 含义说明 |
| --- | --- | --- | --- |
| `failConfirmRounds` | `2` | `1–10` | 连续异常轮次达到该值后确认正式异常态 |
| `recoverConfirmRounds` | `2` | `1–10` | 连续正常轮次达到该值后确认恢复为 `healthy` |
| `minValidProbes` | `2` | `1–20` | 最低有效 TCP 探针数（不足则落入 `check_error_indeterminate`） |
| `tcpMinSuccessRatePct` | `80` | `1–100` | 有效 TCP 总成功率低于此值触发 `partial_degraded` |
| `tcpUnreachableMaxSuccessRatePct` | `20` | `0–99` | 有效 TCP 总成功率不高于此值触发 `endpoint_unreachable` |
| `groupMinSuccessRatePct` | `50` | `1–100` | 单个探针分组区分 `group_ok` 与 `group_failed` 的分界线 |
| `crossBorderMinFailedCnIsps` | `2` | `1–3` | 触发 `suspected_cross_border_restricted` 所需的最少失败大陆运营商数 |

### 分区对照目标、IPv4/IPv6 双栈与独立滞回

- **分区对照与故障隔离**：大陆探针使用国内高可用对照目标（默认 `223.5.5.5:443`、`119.29.29.29:443`），海外探针使用海外对照目标（默认 `1.1.1.1:443`、`8.8.8.8:443`）。对照失败**仅作废对应 `(provider_account_id, probe_group)` 的观测**，绝不污染其他健康分组。
- **单地区计划诚实提示**：若某计划仅配置了大陆探针（无海外对照）且大陆全失败，系统判定为 `endpoint_unreachable` 并强制附加*“本计划未配置海外对照探针，无法区分机器故障与跨境受限”*，绝不臆断为跨境封锁。
- **IPv4 / IPv6 双栈分离统计**：按 `ip_version` 分别计算成功率；若双栈均参与检测但仅单侧失败（如 IPv4 100%、IPv6 0%），自动判定为 `partial_degraded` 并在证据链中清晰标出。
- **辅助诊断信号**：`icmp_ping` 全部超时仅在 TCP 正常时附加*“目标可能禁 Ping，不作为故障判据”*说明；`dns` 与 `tls_sni` 失败记为结构化诊断告警而不覆盖 TCP 正常态。
- **独立滞回与全局严重度汇总**：滞回计数按 `(node_id, plan_id)` 独立存在 `node_plan_states`；`node_current_states` 按严重度权重取最大值：
  `endpoint_unreachable (60) > suspected_cross_border_restricted (50) > partial_degraded (40) > healthy (30) > check_error_indeterminate (20) > unsupported_protocol (10)`。

---

## 2. 多格式无凭据导入与远程订阅同步

| 支持格式 | 典型示例 / 协议头 | 凭据剥离处理 | UDP 识别 |
| --- | --- | --- | --- |
| **主流分享 URI** | `ss://`、`vmess://`（Base64 JSON）、`vless://`、`trojan://` | 剥离 userinfo、UUID `id`、密码 | 标记 `tcp_supported` |
| **UDP 分享 URI** | `hysteria2://`、`hy2://`、`hysteria://`、`tuic://`、`wg://`、`wireguard://` | 剥离认证口令与私钥 | 标记 `udp_unsupported` |
| **Base64 订阅列表** | 标准与 URL-safe 无填充 Base64 | 解码后逐行剥离凭据 | 自动识别 |
| **Clash / Mihomo YAML** | 行内流式 `{...}` 与块级缩进写法 | 白名单仅提取 `name` / `type` / `server` / `port` / `sni` / `servername` / `peer` | 自动标记 `hysteria*` / `tuic` / `wireguard` |
| **sing-box JSON** | `outbounds[]` 数组 | 剥离 `uuid`、`password`、`private_key`、`auth_str` | 自动识别 |
| **手动纯文本行** | `host:port`、`host:port:sni`、`[2001:db8::1]:443:sni` | 无需剥离 | 标记 `tcp_supported` |

### Workers Free 10ms CPU 与防误删专项设计

- **双路径解析**：手动粘贴与上传文件在浏览器本地运行 `parseNodeInputBrowser()`（禁用危险 YAML 自定义 Tag），代理凭据永不离开浏览器；服务端远程订阅同步调用 `parseSubscriptionWorker()`，使用**零分配流式 Clash `proxies:` 提取器**在 `proxies:` 段落结束时立刻中止扫描，O(1) 跳过动辄数万行的 `rules:`（实测仅耗 1–3ms CPU）。
- **远程订阅保护链**：强制 `512 KB` 流式体积上限、`8s` 超时、最多 `3` 跳重定向且**每一跳均复检 SSRF**、`SHA-256` 内容哈希无变化直接短路零写入、检测到复杂 YAML 锚点返回 `skipped_too_large` 提示改用浏览器导入、非空响应解析出 0 个节点时拒绝清空现有节点。
- **去重与多订阅归属**：
  - `endpoint_key = lower(host):port`：同批共享相同地址端口的节点复用一次 TCPing。
  - `identity_key = endpoint_key|lower(sni)|transport_family`：全局节点唯一键。
  - `subscription_nodes` 维护多对多归属关系；仅当所有关联订阅均移除某节点（且 `source_type = 'subscription'`）时才软标记 `removed_from_source`，且刷新绝不覆盖用户在 `manual_override_json` 中手动修改过的名称/标签。
