# NodeCheck Wiki

Welcome to the **NodeCheck** technical documentation. These pages are structured for direct import into a **GitHub Wiki** repository (`<repo>.wiki.git`) and preserve the complete architecture, protocol, database, and API reference referenced from the main [README.md](../README.md) and [README_zh.md](../README_zh.md).

## Documentation Index

| Topic | English | 简体中文 |
| --- | --- | --- |
| **Architecture, Free-Tier Limits & Cost Calculator** | [Architecture & Free Tier](./Architecture-and-Free-Tier.md) | [系统架构、Free 限额与成本计算器](./Architecture-and-Free-Tier-zh.md) |
| **Probe Providers & Self-Hosted Go Agent** | [Providers & Go Agent](./Providers-and-Go-Agent.md) | [拨测供应商与自建 Go 探针](./Providers-and-Go-Agent-zh.md) |
| **6-State Verdict Engine & Multi-Format Import** | [Verdict Engine & Import](./Verdict-Engine-and-Import.md) | [6 态判定引擎与多格式导入](./Verdict-Engine-and-Import-zh.md) |
| **Scheduler, Chunked Queues, DLQ & Notifications** | [Scheduler, Queues & Notifications](./Scheduler-Queues-and-Notifications.md) | [调度队列、死信重放与多维通知](./Scheduler-Queues-and-Notifications-zh.md) |
| **Security, 23-Table D1 Schema & REST API** | [Security, Schema & API](./Security-Schema-and-API.md) | [安全架构、23 表结构与 REST API](./Security-Schema-and-API-zh.md) |
| **Production Deployment, Local Dev & FAQ** | [Deployment & FAQ](./Deployment-and-FAQ.md) | [生产部署、本地开发与 FAQ](./Deployment-and-FAQ-zh.md) |

## Importing into GitHub Wiki

1. Enable **Wiki** in your GitHub repository settings and create an initial placeholder page.
2. Clone the Wiki repo: `git clone https://github.com/<owner>/<repo>.wiki.git`
3. Copy all `.md` files from `wiki/` into the cloned Wiki repo, commit, and `git push`.
   *(GitHub Wiki automatically picks up `_Sidebar.md` as the sidebar navigation and `Home.md` as the landing page.)*
