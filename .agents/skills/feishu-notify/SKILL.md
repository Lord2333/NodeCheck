---
name: feishu-notify
description: Send Feishu (飞书) interactive task completion cards with task name, elapsed duration, and execution result when finishing substantial tasks in NodeCheck, with subagent suppression and per-task aggregation.
---
# Feishu Notification (`feishu-notify`)

在 `NodeCheck` 项目中完成实质性任务、遇到阻塞需要人工确认、或用户明确要求通知时，向飞书推送结构化交互卡片（包含**任务名称、执行耗时、执行结果**）。

## 前置环境变量

运行时从环境变量读取（严禁在代码、日志、命令输出或卡片内容中打印/回显）：
- `FEISHU_WEBHOOK_URL`（必需）
- `FEISHU_SECRET`（可选；配置时自动进行 HMAC-SHA256 v2 加签）

## 核心规则（含 Subagent 聚合防刷屏）

1. **Subagent 禁发**：凡通过 `invoke_subagent` 或 `swarm` 派发的子代理，**严禁**调用 `feishu_notify.py send`，只需在返回给父对话的汇报中写明结果与关键耗时。
2. **父对话统一汇总**：若一个任务拆分为多个 Subagent（例如 Task 1 派发了 2 个 Subagent），父对话必须等同一任务下**全部 Subagent 完成并返回结果后**，再调用一次 `send` 统一推送 **1** 张汇总卡片（在 `--summary` / `--details` 中合并体现各子任务结果）。
3. **多任务分段汇报**：同一回合连续执行多个独立任务（如先 Task 1 再 Task 2）时，分别在各自任务全部完成后使用不同的 `--task-key` 发送，脚本会自动重置并分段计算每个任务的执行耗时。
4. **跳过简单问答**：纯一问一答、未产生实质修改/排查/构建时跳过推送；`Stop` Hook 仅在实质任务未通知或异常中断时自动兜底，且同轮次自动去重。

## 使用方法

在最终回复用户前调用项目内脚本：

```bash
python3 .agents/skills/feishu-notify/scripts/feishu_notify.py send \
  --title "简短任务名称" \
  --status success \
  --summary "核心执行结果总结（1-3 句话）" \
  --details "- 修改文件、Subagent 汇总与验证命令结果" \
  --cwd "$(pwd)"
```

### 可选参数

- `--status`: `success`（已完成并验证）| `info`（调研/规划汇总）| `warning`（部分完成或待确认）| `error`（失败或阻塞）
- `--duration`: 显式指定耗时（秒数如 `95` 或文本如 `1 分 35 秒`）；通常留空，由 `PreInvocation` Hook 自动计算精确耗时
- `--task-key`: 按任务去重键（如 `task1`、`task2`），避免重复推送并用于多任务计时分段
- `--conversation-id`: 可选当前对话 UUID（未传时自动关联当前工作区最近活跃父对话）
- `--summary` / `--details` 均兼容真实换行与命令行字面转义符（`\n`、`\r\n`、`\t`），并保留行内代码 `` `\n` `` 原样展示
