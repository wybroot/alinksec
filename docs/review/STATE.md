# 当前交接状态

更新日期：2026-12-04。产品文档基线：v0.0.4。

## 角色与源码基线

- 当前由用户指派为实现 Agent，按“单条／强关联 2 项一组 → 跑通 CI → 合入 main”节奏推进 `REV-015～023`。
- `main` 最新合并基线：`2562276279039190b2600f74d3b18c17c6f7788a`（PR #60 合入 `REV-021`、PR #61/#62 合入 `REV-016`+`REV-019`、PR #63 合入 `REV-015`；`main` 推入 CI `47224444281` 运行中）。
- 当前交接实现分支：`fix/rev-020-023-command-reliability`（实现提交 `50412ec`，待推远端跑通 27/27 CI 并经 PR 合入 `main`）。

## 当前结论

- `REV-015～023`：3 项 OPEN（`REV-022` P1、`REV-017` P2、`REV-018` P2）、6 项 VERIFY（`REV-021`/`REV-016`/`REV-019`/`REV-015` 已合入 `main`；`REV-020`/`REV-023` 在 `fix/rev-020-023-command-reliability` 待合并），详见 [未解决事项](OPEN-ISSUES.md)。
- 累计 23 项 REV：14 项按原条件 CLOSED、6 项 VERIFY、3 项 OPEN；优先级累计 13 项 P1、10 项 P2。
- `REV-020`+`REV-023`：已完成传输字段规范化去重摘要、配置修复 `command_id` 绑定、服务端与 Agent 30 分钟派发期限门禁、NULL 旧队列拒绝及超时后延迟实果保留。
- 55 项 BKL 保持各自状态（`BKL-005`/`010`/`035` 等保持 `IN_PROGRESS`），共 78 个跟踪编号；第 25／26／27 项现场验收仍延期，第 28 项对全新部署为 N/A。

## 本机验证范围

- Go：`comm` 定向（`TestCommandDigest*`/`TestPersistentDedup*`）与 `fixer` 全量单测（含 `TestConfigFixEnforcesDispatchDeadlineBeforeTouch`）通过；`GOOS=linux GOARCH=amd64 go vet` 通过（Windows `securestate` ACL 与缺 `/usr/bin/dpkg-deb` 相关系统依赖用例交 Linux CI）。
- Java SQLite：`FixTaskServiceTest`（2/2）、`CommandReliabilityIntegrationTest`（8/8）、`BaselinePackageIntegrationTest`（78/78）、`SignatureDeltaIntegrationTest`（4/4）、`UpgradeWatchdogIntegrationTest`（1/1）通过；PostgreSQL 与完整 27 项交远端 CI。

## 下一步

1. 推送 `fix/rev-020-023-command-reliability` 跑通 27/27 CI（并确认 `47224444281` 通过）后经 PR 合入 `main`。
2. 基于最新 `main` 推进下一组：**进程实例（`REV-022` P1）** → **覆盖展示（`REV-017` P2 + `REV-018` P2）**。

## 同步检查

```sh
git status --short --branch
git branch --show-current
git rev-parse HEAD
git ls-remote origin refs/heads/fix/rev-020-023-command-reliability
```
