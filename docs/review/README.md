# 项目审查与跨电脑交接

这是后续审查的最小入口。先读本文和 [STATE.md](STATE.md)，再按任务读取 [未解决事项](OPEN-ISSUES.md) 中对应的缺陷卡，不默认遍历全项目。维护规则已写入根目录 [AGENTS.md](../../AGENTS.md)。

## 分工

- 把控 Agent：检查缺陷、功能完整性、可落地性和实用性，记录证据与验收条件；未经用户重新分配，不修改业务实现。
- 实现 Agent：接受明确任务后修改代码，按 [HANDOFF.md](HANDOFF.md) 回填修改、验证和同步状态，提交复核。
- CI 成功、代码已合并、缺陷关闭、现场验收分别记账。未经逐项证据核对，不把修复提交直接记为 CLOSED。

## 恢复顺序

1. 读取本文与 STATE，确认角色、源码审查基线和下一步。
2. 核对当前仓库，不覆盖他人的未提交修改：

   ```sh
   git status --short --branch
   git rev-parse HEAD
   git log -5 --oneline
   git diff --name-status <STATE中的源码审查基线> HEAD
   git diff --name-status
   git diff --cached --name-status
   ```

3. 未跟踪文件另以 `git status` 核对。跨电脑／Agent 的默认恢复入口为 `main`；确认工作区干净、没有需要保留的本地任务后执行：

   ```sh
   git fetch origin
   git switch main
   git pull --ff-only origin main
   ```

   `git pull` 跟随当前分支的上游，不会自动切换到 `main`。如有未提交修改、本地分叉或明确的未合并实现任务，先保留现场并按交接记录处理，不强制覆盖。同步后重读本文与 STATE，再核对上述增量。基线对象缺失先 fetch；无法恢复基线时明确标为未知，不能假设没有变化。
4. 只读当前任务对应的缺陷卡、变更文件及受影响的调用链／契约。鉴权、持久化、数据库迁移、协议或公共调度变化，需要扩大到受影响模块。
5. 基线不明、架构大改、证据冲突或用户要求时才扩大整体复查。记录是证据索引，不能证明之后的代码仍然正确。
6. 结束前更新状态与单项证据。共享交接入口维护在 `main`；尚未合并的任务必须写明分支和提交并同步对应远端分支。未提交和未推送的内容不算跨电脑交接完成，分支已推送也不代表 `main` 已包含这些内容。

## 按需定位

| 任务 | 优先入口 |
| --- | --- |
| 当前缺陷与修复验收 | [OPEN-ISSUES.md](OPEN-ISSUES.md)，再读单项卡 |
| 功能是否达到设计要求 | [29 项验收总表](DESIGN-ACCEPTANCE.md#29-项验收总表)及[按场景验收记录](DESIGN-ACCEPTANCE.md) |
| 命令超时、重试及业务收尾 | [BKL-026 静态矩阵](backlog/BKL-026.md)、[轻量验证证据](evidence/2026-12-03-command-probes.md) |
| 设计目标、能力及现场缺口 | [85 号总台账](../85-设计目标覆盖与补齐总台账.md) |
| 早期缺陷及关闭证据 | [83 号缺陷索引](../83-项目复查待修复缺陷.md)、[89 号关闭证据](../89-复查缺陷关闭证据核对.md) |
| API、鉴权、业务持久化 | `server/alinksec-gateway/`、`server/alinksec-service/` |
| Agent 执行与通信 | `agent/internal/guard/`、`agent/internal/comm/`、`proto/` |
| 界面与部署 | `web/`、`deploy/`；文档按 [总索引](../README.md) 定位 |

STATE 只保留当前快照，建议不超过 80 行；长证据放单项卡或已有验收文档，避免把聊天过程累积成新的长入口。新增缺陷沿用 REV 编号，不为已存在的 BKL 重复开号。
