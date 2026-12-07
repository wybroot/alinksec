# 当前交接状态

更新日期：2026-12-07。产品文档基线：v0.0.4。

## 角色与源码基线

- 当前由用户指派为实现 Agent，已完成 `REV-015～023`（全部 9 项已合入 `main` 并进入 `VERIFY` 待审）及 `BKL-031`（PR #67）、`BKL-039`（PR #68，CI `47587105770` 27/27 通过）、`BKL-042`（PR #69，CI `47664516123` 27/27 通过）、`BKL-048`（PR #70，CI `47668930195` 27/27 通过）、`BKL-055`（PR #71，CI `47676831518` 27/27 通过）、`BKL-038`（PR #72，CI `47716509156` 27/27 通过）、`BKL-037`（PR #73，`main` CI `47723962054` 27/27 通过）。
- `main` 最新合并基线：`97a976700a69ecad286f33e50eaba424e96d87e7`。
- 当前实现分支：`feat/bkl-027-command-batch-scheduler`（推进 P2 能力缺口 `BKL-027`：统一指令分批调度、跨主机节流与重连公平性，见 [111 号](../111-指令统一分批调度、跨主机节流与重连公平性规范.md)）。

## 当前结论

- `REV-015～023`：0 项 OPEN、9 项 VERIFY（已全部合入 `main`），详见 [未解决事项](OPEN-ISSUES.md)。
- 累计 23 项 REV：14 项按原条件 CLOSED、9 项 VERIFY、0 项 OPEN；优先级累计 13 项 P1、10 项 P2。
- `BKL-031`、`BKL-039`、`BKL-042`、`BKL-048`、`BKL-055`、`BKL-038`、`BKL-037` 已合入 `main`（均保持 `IN_PROGRESS` 保留后续多机/现场验收边界）。
- `BKL-027`：在分支 `feat/bkl-027-command-batch-scheduler` 完成迁移 `V044`、`alinksec.command-dispatch` 配置、四级优先级与 `openBatch` 波次调度、跨主机限流、单实例/集群统一轮询、重连突限与 `/api/ops/health/dispatch` 可观测性，状态转为 `IN_PROGRESS`；第 25／26／27 项现场验收仍延期，第 28 项对全新部署为 N/A。

## 本机验证范围

- 遵循根目录 `AGENTS.md` 2 GiB RAM 串行验证约束，已在提交前依次完成 `generate-sqlite-schema.ps1 -Check`、`node --test web/test/*.test.js`（32/32 通过）、`CommandRepositoryTest,CommandServiceTest,UpgradeServiceTest,CommandPendingAgentsIntegrationTest,CommandBatchSchedulerIntegrationTest,CommandReliabilityIntegrationTest,OpsHealthIntegrationTest,SqliteDatabaseIntegrationTest`（`MAVEN_OPTS=-Xmx256m`，28/28 `alinksec-bootstrap` 用例全部通过）及 `git diff --check`；`AgentChannelSecurityIntegrationTest` 除 2 项依赖 Linux `/usr/bin/dpkg-deb` 的夹具用例外其余 18 项全部通过；PostgreSQL 迁移与完整浏览器/镜像测试交远端 CI（27 项）。

## 下一步

1. 推送 `feat/bkl-027-command-batch-scheduler` 并跟踪远端 CI（27/27 通过）后通过 PR 合入 `main`。
2. 后续由审查 Agent 复核关闭 `REV-015～023` 或继续推进其余 P2 待办（如 `BKL-004`、`BKL-008`、`BKL-013`、`BKL-015`、`BKL-047`、`BKL-051`）。

## 同步检查

```sh
git status --short --branch
git branch --show-current
git rev-parse HEAD
git ls-remote origin refs/heads/feat/bkl-027-command-batch-scheduler
```
