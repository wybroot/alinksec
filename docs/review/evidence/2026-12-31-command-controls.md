# 2026-12-31 命令处置与修复回归补证

ALinkSec 是用户自研并自有的终端安全产品。本次只在用户自有测试机、临时数据库、隔离 Docker 网络和临时 Agent 容器中做防御性自测，不涉及未授权目标或攻击工具。临时容器和数据已在每轮结束时销毁。

## REV-022

- SQLite 和 PostgreSQL 17 串行执行 `CommandReliabilityIntegrationTest,HostCommandVisibilityIntegrationTest,ProcessInstanceKillIntegrationTest,FixTaskServiceTest,BaselinePackageIntegrationTest`，各 100 项通过。
- `host-command-visibility.test.js`、`console-boundaries.test.js`、`audit-log.test.js`、`notify-receipt.test.js` 共 24 项通过。当前生产构建的 Chromium 回放 31 项通过，包含主机详情、人工处置指令记录、迟到回执和重复查询边界。
- 隔离 Docker 网络启动 PostgreSQL 17、Redis、RabbitMQ、双服务端和一个原生 Linux Agent。临时容器内启动 `sleep` 子进程，触发真实主机进程采集，再使用 `processCreateTimeMs` 和 `processExe` 调用生产处置接口。Agent 返回成功回执，数据库命令为 `DONE`，目标进程退出。审计拒绝时另一条 Agent 控制命令没有落库，恢复后只产生一条新命令。

## REV-023

- 上述双库 100 项回归覆盖配置修复的命令关联、过期未派发拒绝、发送竞态、执行中超时、迟到结果保留和重复结果收敛。前端回放显示排队、发送、运行、超时及迟到成功的区别。
- 仍待真实系统上的离线超过期限再上线、配置文件保持不变、实际 Agent 重连以及集群换节点演练。当前证据没有宣称这些现场条件已通过。

## 边界

本地 Maven 回归使用现有生产服务代码和隔离数据库。Go Agent 依赖在本机代理不可用时未重新下载，真实处置证据使用此前构建的同版 Linux Agent 二进制。没有操作开发服在线主机，没有发真实外部通知，没有发版或部署生产环境，也没有运行远端 CI。
