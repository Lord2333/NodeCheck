# NodeCheck 任务完成飞书推送卡片设计文档

- **日期**：2026-12-09
- **状态**：待确认（Pending Approval）
- **规模评估**：小型独立功能变更（仅在仓库内新增 Antigravity 工作区规则、技能脚本、Hook 配置与单元测试，不修改 NodeCheck 业务代码、D1 Schema、API 或前端页面）

---

## 1. 背景与目标（Intent & Why）

用户在对 `NodeCheck` 进行「框架规划」与「代码」开发时，希望 AI 助手在完成任务（含多 Subagent 协作任务）后，自动向飞书发送一张结构化的任务完成推送卡片，包含：**任务名称、执行耗时、执行结果**等信息，并在使用多个 Subagent 协作时避免刷屏。

### 目标（Goals）
1. 在 `NodeCheck` 仓库内落地自包含的 Antigravity 任务完成飞书推送能力（复用环境变量 `FEISHU_WEBHOOK_URL` 与可选 `FEISHU_SECRET`）。
2. 飞书卡片清晰展示：**任务名称**、**执行耗时**、**执行结果**（状态色标 + 核心摘要 + 变更/验证明细）、**项目名称/目录**与**完成时间（UTC+8）**。
3. 支持 **Subagent 统一聚合推送**：Subagent 执行期间与结束时不单独发推送；同一任务下所有 Subagent 完成后，由父对话统一发送 **1** 张汇总卡片。
4. 支持**兜底与去重**：正常完成由 AI 主动发送富摘要卡片；若遇报错或轮次上限中断，`Stop` Hook 自动兜底补发，同轮次绝不重复发送。

### 非目标与反目标（Non-Goals & Anti-Goals）
- **非目标**：不修改 `NodeCheck` 服务端业务告警通道（`apps/worker/src/notifications/` 已另行提供业务节点探测告警，含 `feishu` Webhook）。
- **非目标**：不绕过 Antigravity 对话沙盒隔离去修改其他已打开 VM 的本地磁盘文件。
- **反目标**：禁止将 `FEISHU_WEBHOOK_URL` 或 `FEISHU_SECRET` 写入仓库文件或在日志/卡片中回显；禁止 Subagent 各自刷屏推送；禁止简单一问一答刷屏。

---

## 2. 约束条件（Constraints）

1. **跨会话生效方式（重要）**：
   - Antigravity 不同远程会话（如 `@[conversation:"框架规划"]`、`@[conversation:"代码"]`）运行在相互隔离的 VM 中，不共享磁盘状态。
   - 本次改动提交并推送到 `Lord2333/NodeCheck` 后，新建会话会自动加载；已在运行中的 `框架规划` / `代码` 会话需拉取最新代码（`git pull`）后才会生效。
2. **工作区配置优先级**：
   - 按 Antigravity 定制发现规则，仓库根目录的 `.agents/skills/feishu-notify/`、`AGENTS.md` 与 `.agents/hooks.json` 会自动在本项目会话中生效，且优先级高于全局 `~/.gemini/skills/`。
3. **环境变量鉴权**：
   - 运行时读取 `FEISHU_WEBHOOK_URL` 与可选 `FEISHU_SECRET`（HMAC-SHA256 v2 加签，与官方飞书自定义机器人协议一致）。当未配置 `FEISHU_WEBHOOK_URL` 时静默跳过（Hook 恒 fail-open，不阻断 Agent 执行）。
4. **不影响业务构建与测试**：
   - `AGENTS.md`、`.agents/` 与 `docs/` 不进入 `apps/*` / `packages/*` 构建产物。

---

## 3. 备选方案对比（Approaches）

| 方案 | 做法 | 权衡 | 结论 |
| :--- | :--- | :--- | :--- |
| **方案 A（已选）**：项目级技能 + 生命周期 Hook 闭环 | `.agents/hooks.json` 负责精确计时、Subagent 识别与异常兜底；`AGENTS.md` + `.agents/skills/feishu-notify/` 负责让父对话在所有 Subagent 完成后发送富摘要卡片 | 兼顾高质量 AI 任务摘要、精准耗时统计与报错兜底；会在仓库内新增 `.agents/` 与 `AGENTS.md` | **采用** |
| **方案 B**：仅用生命周期 Hook（无 AI 主动调用） | 仅靠 `PreInvocation` + `Stop` Hook 自动触发推送 | 零额外调用，但 Hook 仅能读取原始 `lastUserInput` 和 `terminationReason`（如 `NO_TOOL_CALL`），缺乏清晰任务名称与具体执行结果明细 | 舍弃 |
| **方案 C**：仅用脚本 + `AGENTS.md`（无 `hooks.json`） | 仅提供规则与 CLI 脚本由 AI 调用 | 无法在回合开始自动打点计时，且异常/超限中断时无兜底通知 | 舍弃 |

---

## 4. 详细设计（Design）

### 4.1 仓库文件落点

1. `.agents/hooks.json`：配置 `PreInvocation`、`PostToolUse`、`Stop` 三个生命周期 Hook。
2. `.agents/skills/feishu-notify/SKILL.md`：项目级飞书推送技能说明（覆盖全局同名技能，补充 `--duration`、`--task-key` 与 Subagent 聚合约定）。
3. `.agents/skills/feishu-notify/scripts/feishu_notify.py`：核心执行脚本（支持 `send`、`hook-pre-invocation`、`hook-post-tool`、`hook-stop`）。
4. `.agents/skills/feishu-notify/tests/test_feishu_notify.py`：Python `unittest` 自动化测试套件。
5. `AGENTS.md`：仓库根目录工作区规则，明确：
   - 父对话在实质任务完成（含其派发的全部 Subagent 完成后）时调用项目内 `feishu_notify.py send` 统一发送 1 张卡片；
   - Subagent 禁止直接调用 `feishu_notify.py send`，仅向父对话汇报结果；
   - 简单闲聊/一句话问答默认跳过。

### 4.2 飞书交互卡片结构

使用飞书 `msg_type: "interactive"` 卡片（`wide_screen_mode: true`），按状态着色标题栏（`green` ✅ / `blue` ℹ️ / `orange` ⚠️ / `red` ❌）：

- **Header**：`{emoji} NodeCheck · {任务名称}`
- **核心信息区（结构化 Markdown / 分栏字段）**：
  - **任务名称**：`{title}`
  - **执行耗时**：`{duration_text}`（如 `42 秒`、`2 分 15 秒`、`1 小时 03 分`）
  - **执行结果**：`{状态标签}` + `{summary}`（例如：已完成 / 部分完成 / 失败阻塞）
  - **变更与验证明细**（可选 `details`）：修改文件、测试/构建结果、各 Subagent 汇总结果
- **Footer / 备注**：`项目：NodeCheck ({cwd_short}) · 完成时间：YYYY-MM-DD HH:MM:SS (UTC+8)`

### 4.3 执行耗时统计机制

状态文件保存在 `/tmp/feishu_notify_state_<workspace_hash>.json`（与当前 VM 及同 VM 下 Subagent 共享，不污染仓库目录）：

1. **回合开始打点（`hook-pre-invocation`）**：
   - `PreInvocation` 在 `invocationNum == 0` 时触发（同一回合后续模型调用直接跳过，保持毫秒级开销）。
   - 若该 `conversationId` 尚未被识别为 Subagent：记录 `turn_started_at = now`、`task_started_at = now`、`tool_count = 0`、`subagent_dispatched = false`、`turn_notified = false`。
2. **耗时计算优先级**：
   - 若 `send` 显式传入 `--duration`（如 `--duration 95` 或 `--duration "1分35秒"`），直接使用传入值；
   - 否则读取当前会话的 `task_started_at`（回退 `turn_started_at`），计算 `elapsed = max(0, now - started_at)` 并格式化为中文可读耗时；
   - 若同一长回合内连续完成多个任务（例如先完成 Task 1 再完成 Task 2），每次调用 `send` 成功后自动将 `task_started_at` 刷新为 `now`，确保下一任务耗时独立准确。

### 4.4 Subagent 识别、防刷屏与统一汇总机制

遵循「**Subagent 静默汇报、父对话全员完成后统一推送**」双保险策略：

1. **规则层（`AGENTS.md` + `SKILL.md`）**：
   - **Subagent 身份约束**：凡通过 `invoke_subagent` / `swarm` 派发的子代理，禁止调用 `feishu_notify.py send`，仅在返回给父对话的汇报中包含自身执行结果与关键耗时。
   - **父对话聚合发送**：若 Task 1 派发了多个 Subagent（例如 2 个），父对话等待所有 Subagent 返回结果并汇总验证后，再调用一次 `feishu_notify.py send`，在 `--summary` / `--details` 中一并体现各 Subagent 的结果；父对话不逐个单独推送。
2. **Hook 层（`hook-post-tool` + `hook-stop`）**：
   - **派发登记（`PostToolUse`，matcher: `invoke_subagent|swarm`）**：从 `toolCall.args` 提取已派发 Subagent 的 `Prompt`（或 `swarm` 的 `brief`）文本指纹（Normalized SHA-256），连同 `parentConversationId` 写入状态文件的 `dispatched_subagents`（TTL 2 小时）。
   - **Subagent 静默拦截（`PreInvocation` / `Stop`）**：当某个会话的 `lastUserInput` 指纹命中 `dispatched_subagents`（且其 `conversationId != parentConversationId`）时，将其标记为 `is_subagent = true`；该会话的 `Stop` Hook 直接输出 `{"decision": "stop"}`，绝不发送推送。
   - **父对话等待期拦截（`Stop`）**：当父对话派发 Subagent 后暂停等待消息唤醒时，Antigravity `Stop` payload 中 `fullyIdle` 为 `false`。`hook-stop` 检测到 `fullyIdle == false` 且非 `ERROR` / 限额终止时，直接静默放行，不提前发卡。
   - **最终兜底与去重（`Stop`）**：仅当满足以下全部条件时，`hook-stop` 才发送兜底卡片：
     1. 当前会话不是 Subagent（`is_subagent == false`）；
     2. `terminationReason != "USER_CANCELED"`；
     3. `fullyIdle != false`（或属于 `ERROR` / `MAX_INVOCATIONS` / `MAX_FORCED_INVOCATIONS` / `MAX_TOKEN_BUDGET_EXCEEDED` 异常终止）；
     4. 本轮未调用过 `send`（`turn_notified == false`）；
     5. 属于实质任务或异常结束（`tool_count >= 1` 或 `terminationReason in ERROR_OR_LIMIT_REASONS`），从而自然跳过零工具调用的简单闲聊问答。

---

## 5. 测试与验证计划（Verification）

1. **Python 单元测试**（`python3 -m unittest discover -s .agents/skills/feishu-notify/tests -v`）：
   - 验证耗时格式化（秒 / 分秒 / 时分秒）、自动读取 `task_started_at` 与多任务断点重置；
   - 验证飞书卡片 Payload 结构（`msg_type: "interactive"`、状态色模板、任务名称、执行耗时、执行结果、HMAC-SHA256 签名）；
   - 验证 Subagent 场景：父对话 `PostToolUse(invoke_subagent)` 登记 2 个 Subagent 后，2 个 Subagent 各自的 `Stop` Hook 均静默跳过；父对话在 `fullyIdle: false` 时等待跳过；全员完成后父对话调用 `send` 发送 1 张汇总卡片，随后父对话 `Stop(fullyIdle: true)` 不重复发送；
   - 验证兜底场景：父对话发生 `ERROR` 且未调用 `send` 时，`Stop` Hook 补发 1 张带耗时和错误信息的告警卡片；零工具调用的普通 `NO_TOOL_CALL` 跳过推送；未设 `FEISHU_WEBHOOK_URL` 时安全跳过且不报错。
2. **真机 Webhook 验证（可选，征得确认后）**：使用当前已注入的 `$FEISHU_WEBHOOK_URL` 发送一条试运行通知卡片（不回显任何环境变量）。
3. **NodeCheck 原有测试回归**：确认 `pnpm test` 或工作区配置未受任何影响。
