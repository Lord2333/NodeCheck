# NodeCheck 任务完成飞书推送卡片 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在 `NodeCheck` 仓库中实现工作区级任务完成飞书推送卡片能力，支持自动统计执行耗时、Subagent 静默防刷屏与按任务全员完成后的统一汇总推送，以及报错/超限 `Stop` Hook 兜底。

**Architecture:** 在 `.agents/skills/feishu-notify/scripts/feishu_notify.py` 实现无第三方依赖的 Python 3.12 CLI 与 Hook 处理引擎，使用文件锁保护的 `/tmp/feishu_notify_state_<workspace_hash>.json` 在同 VM 父对话与 Subagent 间共享计时与派发指纹；配合 `.agents/hooks.json`（`PreInvocation`、`PostToolUse`、`Stop`）与根目录 `AGENTS.md` / `.agents/skills/feishu-notify/SKILL.md` 完成规则与运行时的双重闭环。

**Tech Stack:** Python 3.12（仅标准库：`argparse`, `datetime`, `fcntl`, `hashlib`, `hmac`, `json`, `os`, `pathlib`, `sys`, `time`, `urllib`, `unittest`）、Antigravity Workspace Hooks / Rules / Skills（`.agents/hooks.json`, `.agents/skills/`, `AGENTS.md`）。

**Spec:** [docs/superpowers/specs/2026-12-09-feishu-task-notify-design.md](../specs/2026-12-09-feishu-task-notify-design.md)

## Global Constraints

- 仅使用 Python 标准库，不引入第三方依赖，不修改 `NodeCheck` 业务代码（`apps/*`、`packages/*`、`migrations/*`）。
- 运行时读取环境变量 `FEISHU_WEBHOOK_URL`（必需）与 `FEISHU_SECRET`（可选）；严禁将密钥写入仓库或在 stdout/stderr/卡片内容中回显。
- 未配置 `FEISHU_WEBHOOK_URL` 时，Hook 必须 fail-open（返回退出码 0 并输出合法 JSON，不阻断 Agent 运行）。
- 所有 Hook（`PreInvocation`、`PostToolUse`、`Stop`）按 Antigravity camelCase protojson 契约读取 stdin 并输出规范 JSON。
- 不同会话的 VM 隔离限制下，本项目文件需提交并推送到 `Lord2333/NodeCheck` 的 `origin` 仓库，供「框架规划」「代码」等会话拉取同步后生效。

## Review Focus

1. **Subagent 经 `send_message` 二次唤醒**：父对话向已空闲的 Subagent 续发指令时，`lastUserInput` 不再匹配首次 `invoke_subagent` Prompt；状态中必须在 `PostToolUse(send_message)` 及首次识别时持久保留 `conversations[id].is_subagent = True`，确保其后续 `Stop` 仍静默。
2. **父对话等待 Subagent 期间暂停（`fullyIdle: false`）**：父对话调用 `invoke_subagent` 后停止调工具等待唤醒，`Stop` 会带 `fullyIdle: false` 触发；`hook-stop` 必须放行而不提前发卡。
3. **单回合多任务连续执行（Task 1 → Task 2）**：每次成功调用 `send` 后必须重置 `task_started_at = now`（并记录可选 `--task-key` 去重），确保 Task 2 卡片展示的是 Task 2 自身耗时而非累计总耗时。
4. **简单问答跳过 vs 异常终止兜底**：`tool_count == 0` 的正常 `NO_TOOL_CALL` 应跳过 `Stop` 兜底；而 `ERROR` / `MAX_INVOCATIONS` / `MAX_FORCED_INVOCATIONS` / `MAX_TOKEN_BUDGET_EXCEEDED` 即使 `tool_count == 0` 或 `fullyIdle == false` 也必须发出告警卡片。
5. **异常输入与高并发安全**：损坏的 stdin JSON、损坏的状态文件、缺失的 `FEISHU_WEBHOOK_URL`、或含敏感路径的异常文本均不得崩溃或泄露敏感 URL/Token，且状态读写需带文件锁与原子替换。

---

## File Structure

- Create: `.agents/skills/feishu-notify/scripts/feishu_notify.py` — 核心通知脚本（卡片构建与加签、状态锁管理、耗时统计、Subagent 指纹识别、`send` 与三大 Hook 子命令）
- Create: `.agents/skills/feishu-notify/tests/test_feishu_notify.py` — `unittest` 单元测试套件（覆盖所有核心逻辑与 5 类 Review Focus 边界）
- Create: `.agents/skills/feishu-notify/SKILL.md` — 工作区级 `feishu-notify` 技能文档（含 `--duration`、`--task-key` 与 Subagent 汇总规范）
- Create: `.agents/hooks.json` — 注册 `PreInvocation`、`PostToolUse`、`Stop` 生命周期 Hook
- Create: `AGENTS.md` — 仓库根目录规则（父对话任务完成后统一发卡、Subagent 禁发、简单问答跳过）

---

### Task 1: 实现 `feishu_notify.py` 状态计时、Subagent 识别与卡片构建核心

**Files:**
- Create: `.agents/skills/feishu-notify/scripts/feishu_notify.py`
- Test: `.agents/skills/feishu-notify/tests/test_feishu_notify.py`

**Interfaces:**
- Produces:
  - `format_duration(seconds: float) -> str`
  - `parse_duration_arg(raw: str | None) -> str | None`
  - `hash_prompt(text: str) -> str`
  - `normalize_text(text: str) -> str`
  - `resolve_workspace_root(cwd: str | None = None, workspace_paths: list[str] | None = None) -> Path`
  - `get_state_path(workspace_root: Path) -> Path`
  - `locked_state_update(state_path: Path, mutator: Callable[[dict], T]) -> T`
  - `gen_sign(timestamp: str, secret: str) -> str`
  - `scrub_secret_text(text: str, webhook_url: str = "", secret: str = "") -> str`
  - `build_feishu_card_payload(title: str, status: str, summary: str, duration_text: str, details: str = "", cwd: str = "", project_name: str = "NodeCheck", secret: str = "", now_ts: float | None = None) -> dict`
  - `send_feishu_card(...) -> tuple[bool, str]`

- [ ] **Step 1: 编写卡片结构、加签、耗时格式化与状态锁的失败测试**

在 `.agents/skills/feishu-notify/tests/test_feishu_notify.py` 中编写以下测试方法：
- `test_format_duration_variants`: 断言 `0.4 -> "< 1 秒"`, `42 -> "42 秒"`, `125 -> "2 分 05 秒"`, `3665 -> "1 小时 01 分 05 秒"`。
- `test_parse_duration_arg`: 断言 `"95" -> "1 分 35 秒"`, `"约 2 分钟" -> "约 2 分钟"`, `"" / None -> None`。
- `test_build_feishu_card_payload_fields_and_signature`: 断言返回 `msg_type == "interactive"`、`card.header.template == "green"`、`card.elements` 内包含「任务名称」「执行耗时」「执行结果」「所属项目」字段以及 `summary` / `details` / `note` 时间戳；当传入 `secret` 时校验 `timestamp` 与 `sign`（使用标准库 `hmac`/`hashlib`/`base64` 独立重算校验一致）。
- `test_scrub_secret_text_redacts_webhook_and_secret`: 断言错误文本中的完整 `FEISHU_WEBHOOK_URL`、`/hook/<token>` 及 `FEISHU_SECRET` 均被替换为 `[REDACTED]`。
- `test_resolve_workspace_root_walks_up_from_subdir`: 创建临时目录树 `<tmp>/.git` 与 `<tmp>/apps/worker`，断言传入 `cwd="<tmp>/apps/worker"` 解析出 `<tmp>`。

- [ ] **Step 2: 运行测试确认失败**

Run: `python3 -m unittest discover -s .agents/skills/feishu-notify/tests -v`
Expected: FAIL (`ModuleNotFoundError` 或找不到 `feishu_notify`)

- [ ] **Step 3: 在 `.agents/skills/feishu-notify/scripts/feishu_notify.py` 实现基础工具函数、状态文件锁与飞书交互卡片构建**

实现 `normalize_text`、`hash_prompt`、`format_duration`、`parse_duration_arg`、`resolve_workspace_root`、`get_state_path`、`locked_state_update`（使用 `fcntl.flock` + `tempfile` 原子 `os.replace` + 过期记录清理）、`gen_sign`、`scrub_secret_text`、`build_feishu_card_payload` 与 `send_feishu_card`（复用并增强对 `/hook/<token>`、webhookUrl 与 secret 的脱敏）。

- [ ] **Step 4: 运行测试确认通过**

Run: `python3 -m unittest discover -s .agents/skills/feishu-notify/tests -v`
Expected: PASS (Task 1 全部测试通过)

- [ ] **Step 5: 提交 Task 1**

```bash
git add .agents/skills/feishu-notify/scripts/feishu_notify.py .agents/skills/feishu-notify/tests/test_feishu_notify.py
git commit -m "feat(feishu-notify): add workspace card builder, timer utils, and locked state"
```

---

### Task 2: 实现 `hook-pre-invocation`、`hook-post-tool`、`hook-stop` 与 `send` 子命令

**Files:**
- Modify: `.agents/skills/feishu-notify/scripts/feishu_notify.py`
- Modify: `.agents/skills/feishu-notify/tests/test_feishu_notify.py`

**Interfaces:**
- Consumes: Task 1 中定义的全部工具函数与状态锁方法
- Produces:
  - `handle_pre_invocation(payload: dict, now_ts: float | None = None) -> dict`
  - `handle_post_tool(payload: dict, now_ts: float | None = None) -> dict`
  - `handle_stop(payload: dict, sender: Callable | None = None, now_ts: float | None = None) -> dict`
  - `handle_send(args: argparse.Namespace, sender: Callable | None = None, now_ts: float | None = None) -> int`
  - CLI 子命令：`send`、`hook-pre-invocation`、`hook-post-tool`、`hook-stop`

- [ ] **Step 1: 编写覆盖全部生命周期与 5 类 Review Focus 的失败测试**

在 `.agents/skills/feishu-notify/tests/test_feishu_notify.py` 中新增测试（全部通过 `FEISHU_NOTIFY_STATE_FILE` 临时文件与 mock sender 验证，不发真实网络请求）：
- `test_parent_turn_timing_and_send_dedup`: 模拟 `PreInvocation(invocationNum=0)` 打点，`PostToolUse(run_command)` 计数，`send` 在 `t+65s` 调用后卡片包含 `"1 分 05 秒"` 且仅发 1 次；随后父对话 `Stop(fullyIdle=True, terminationReason="NO_TOOL_CALL")` 不重复发送。
- `test_subagent_suppression_and_parent_aggregation`: 模拟 Task 1 父对话调用 `PostToolUse(invoke_subagent)` 派发 2 个 Subagent（不同 Prompt），2 个 Subagent 各自依次触发 `PreInvocation` 和 `Stop(NO_TOOL_CALL)`，断言两者均被识别为 Subagent 并 **0 次发送**；父对话等待期间触发 `Stop(fullyIdle=False, NO_TOOL_CALL)` 断言 **0 次发送**；最后父对话调用 `send` 发送 1 张 Task 1 汇总卡片（包含总耗时），随后父对话 `Stop(fullyIdle=True)` 不重复发送。
- `test_resumed_subagent_via_send_message_remains_suppressed` *(Review Focus #1)*: `PostToolUse(send_message, args={"Recipient": "sub_1"})` 之后，即使 `sub_1` 的新 `lastUserInput` 与初始 Prompt 不同，其 `Stop` 仍被静默拦截。
- `test_multi_task_turn_resets_task_timer_and_dedups_task_key` *(Review Focus #3)*: 同一父会话先完成 `task1`（`t+30s`）发卡后，再完成 `task2`（`t+80s`），断言 `task2` 卡片耗时为 `"50 秒"` 而非 `"1 分 20 秒"`；重复调用相同 `--task-key task1` 被跳过不重发。
- `test_trivial_qa_skipped_while_error_or_limit_triggers_fallback` *(Review Focus #4)*: `tool_count == 0` 且 `NO_TOOL_CALL` 时 `Stop` 不发送；`terminationReason == "ERROR"` 或 `"MAX_INVOCATIONS"`（即使 `tool_count == 0` 或 `fullyIdle == False`）时 `Stop` 兜底发送包含耗时与结束原因的卡片。
- `test_corrupt_stdin_state_or_missing_webhook_fails_open` *(Review Focus #5)*: 损坏状态文件与缺失 `FEISHU_WEBHOOK_URL` 时，三个 Hook CLI 子进程均返回退出码 `0` 且输出合法 JSON。

- [ ] **Step 2: 运行测试确认新用例失败**

Run: `python3 -m unittest discover -s .agents/skills/feishu-notify/tests -v`
Expected: FAIL (`ImportError` 或缺失 `handle_pre_invocation` 等符号)

- [ ] **Step 3: 在 `.agents/skills/feishu-notify/scripts/feishu_notify.py` 实现四大子命令与逻辑**

关键逻辑要点：
1. `handle_pre_invocation`: 读取 `conversationId`、`invocationNum`、`lastUserInput`、`cwd`、`workspacePaths`。若 `lastUserInput` 指纹命中 `dispatched_subagents` 且 `conv_id != parent_conversation_id`，标记 `conv.is_subagent = True`；仅当 `invocationNum == 0` 时初始化/重置 `turn_started_at`、`task_started_at`、`tool_count = 0`、`turn_notified = False`、`sent_task_keys = []`。返回 `{"injectSteps": [], "terminationBehavior": ""}`（严格符合 `PreInvocationHookResult` 契约）。
2. `handle_post_tool`: 对 `run_command|write_to_file|replace_file_content|multi_replace_file_content|invoke_subagent|swarm|send_message` 递增 `conv.tool_count`；若 `tool_name == "invoke_subagent"` 提取 `args.Subagents[].Prompt`（及 `Role`）写入 `dispatched_subagents`；若 `tool_name == "swarm"` 且 `args.action == "add"` 提取 `args.brief` 写入 `dispatched_subagents`；若 `tool_name == "send_message"` 且存在 `args.Recipient` 且 `Recipient != conv_id`，直接将 `conversations[Recipient].is_subagent = True`。返回 `{}`。
3. `handle_send`: 解析 `--title`, `--status`, `--summary`, `--details`, `--cwd`, `--conversation-id`, `--duration`, `--task-key`。通过 `conversation_id` 或最近活跃非 Subagent 会话读取 `task_started_at`（回退 `turn_started_at`）自动计算耗时；若 `--task-key` 已在 `sent_task_keys` 中则跳过防重（输出提示并退出 0）；发送成功后更新 `last_sent_at`、`consumed_by_stop = False`、`turn_notified = True`、追加 `task_key`，并将 `task_started_at = now`。
4. `handle_stop`: 若 `terminationReason == "USER_CANCELED"` 放行；检查 `conv.is_subagent` 或 `lastUserInput` 指纹匹配 `dispatched_subagents` 则放行；若 `terminationReason not in ERROR_OR_LIMIT_REASONS`：
   - 若 `fullyIdle is False` 放行；
   - 若 `turn_notified` 或未消费且在 TTL 内的同对话 `last_sent_at` 存在，标记 `consumed_by_stop = True` 并放行；
   - 若 `tool_count == 0`（简单问答）放行；
   其余情况自动组装任务名（来自 `lastUserInput` 摘要）、执行耗时（来自 `task_started_at` / `turn_started_at`）与执行结果发送兜底卡片，并始终输出 `{"decision": "stop"}`。

- [ ] **Step 4: 运行全量 Python 测试确认通过**

Run: `python3 -m unittest discover -s .agents/skills/feishu-notify/tests -v`
Expected: PASS (所有单测通过)

- [ ] **Step 5: 提交 Task 2**

```bash
git add .agents/skills/feishu-notify/scripts/feishu_notify.py .agents/skills/feishu-notify/tests/test_feishu_notify.py
git commit -m "feat(feishu-notify): add hook handlers, turn timer, and subagent aggregation"
```

---

### Task 3: 配置 `.agents/hooks.json`、工作区 `SKILL.md` 与 `AGENTS.md` 规则

**Files:**
- Create: `.agents/hooks.json`
- Create: `.agents/skills/feishu-notify/SKILL.md`
- Create: `AGENTS.md`

**Interfaces:**
- Consumes: Task 2 提供的 CLI 子命令 `hook-pre-invocation`、`hook-post-tool`、`hook-stop` 与 `send`
- Produces: Antigravity 工作区自动加载的 Hooks、Skill 与 Rules 配置

- [ ] **Step 1: 写入 `.agents/hooks.json`**

按 `agy-customizations/docs/hooks.md` 规范配置（注意 `hooks.json` 命令工作目录为 `.agents/` 所在目录，故使用相对路径 `./skills/feishu-notify/scripts/feishu_notify.py`）：
- `PreInvocation`: 调用 `python3 -I -B ./skills/feishu-notify/scripts/feishu_notify.py hook-pre-invocation`（`timeout: 5`）
- `PostToolUse`: `matcher: "run_command|write_to_file|replace_file_content|multi_replace_file_content|invoke_subagent|swarm|send_message"`，调用 `python3 -I -B ./skills/feishu-notify/scripts/feishu_notify.py hook-post-tool`（`timeout: 5`）
- `Stop`: 调用 `python3 -I -B ./skills/feishu-notify/scripts/feishu_notify.py hook-stop`（`timeout: 10`）

- [ ] **Step 2: 写入 `.agents/skills/feishu-notify/SKILL.md` 与 `AGENTS.md`**

- `.agents/skills/feishu-notify/SKILL.md`：说明本工作区脚本路径（`.agents/skills/feishu-notify/scripts/feishu_notify.py`）、`send` 参数（`--title`、`--status`、`--summary`、`--details`、`--cwd`、`--duration`、`--task-key`）、Subagent 禁止发送、父对话等待全部 Subagent 完成再统一汇总发送。
- `AGENTS.md`：写入清晰简练的中文/英文工作区规则：
  - 父对话完成实质任务（代码修改、构建/测试、架构规划、多步调研或阻塞）后，在最终回复前调用 `.agents/skills/feishu-notify/scripts/feishu_notify.py send` 发送飞书卡片（含任务名称、执行结果；耗时由 Hook 自动统计或通过 `--duration` 补充）。
  - 包含 Subagent 的任务：Subagent（通过 `invoke_subagent` / `swarm` 派发）**严禁**自行调用推送脚本，只需向父对话返回结果；父对话需等待同一任务下的全部 Subagent 完成并汇总结果后，再统一发送 **1** 次推送卡片。
  - 简单一问一答跳过推送；严禁输出或回显 `FEISHU_WEBHOOK_URL` / `FEISHU_SECRET`。

- [ ] **Step 3: 校验 JSON 语法、Hook 端到端管道测试与 NodeCheck 原有构建/测试回归**

Run:
1. `python3 -c 'import json; json.load(open(".agents/hooks.json"))'`
2. 从 `.agents/` 目录模拟 stdin 管道验证三条 Hook 命令返回 exit 0 且 stdout 为合法 JSON
3. `python3 -m unittest discover -s .agents/skills/feishu-notify/tests -v`
4. `pnpm test`（确认 NodeCheck 原有测试套件不受任何影响）

- [ ] **Step 4: 提交 Task 3（连同 spec & plan 文档）并推送到 `origin`**

```bash
git add docs/superpowers/specs/2026-12-09-feishu-task-notify-design.md \
        docs/superpowers/plans/2026-12-09-feishu-task-notify.md \
        .agents/hooks.json \
        .agents/skills/feishu-notify/SKILL.md \
        AGENTS.md
git commit -m "feat(feishu-notify): wire workspace hooks, skill, and subagent notification rules"
git push origin HEAD
```

- [ ] **Step 5: 发送一条真实飞书测试推送卡片验证上线结果**

使用项目内的 `.agents/skills/feishu-notify/scripts/feishu_notify.py send` 向已配置的 `$FEISHU_WEBHOOK_URL` 发送一条实机测试通知卡片（含本次任务名称、执行耗时、执行结果与提交状态），确认飞书接口返回 `Feishu notification sent successfully.`。
