# NodeCheck Workspace Rules

<!-- BEGIN NODECHECK FEISHU NOTIFY -->
## 任务完成飞书推送规范

当环境变量 `FEISHU_WEBHOOK_URL` 已配置时，遵循以下任务通知约定（严禁打印或回显 `FEISHU_WEBHOOK_URL` 与 `FEISHU_SECRET`）：

1. **如果你是父对话 / 主控 Agent**：
   - 在完成实质性任务（架构规划、代码修改、测试构建、多步调研、部署或遇到阻塞）后、向用户输出最终答复前，使用 `feishu-notify` 技能运行项目脚本发送飞书任务卡片：
     ```bash
     python3 .agents/skills/feishu-notify/scripts/feishu_notify.py send \
       --title "任务名称" \
       --status success \
       --summary "执行结果摘要" \
       --details "- 变更与验证明细" \
       --cwd "$(pwd)"
     ```
   - 卡片会自动读取 `.agents/hooks.json` 记录的开始时间计算**执行耗时**，并展示**任务名称**与**执行结果**。
   - **Subagent 统一汇总防刷屏**：当某个任务（例如 Task 1）派发了多个 `invoke_subagent` / `swarm` 子代理时，必须等待该任务下的**全部子代理完成并返回结果**后，再统一调用一次 `send` 发送 **1** 张汇总卡片，严禁按子代理逐个发送。
   - 简单一问一答的闲聊或单句查询无需推送。

2. **如果你是被派发的 Subagent（子代理）**：
   - 严禁自行调用 `feishu_notify.py` 发送任何飞书通知。
   - 只需将你的执行结果、改动文件与校验输出返回给父对话，由父对话统一汇总推送。
<!-- END NODECHECK FEISHU NOTIFY -->
