# 当前交接状态

更新日期：2026-12-04。产品文档基线：v0.0.4。

## 角色与源码基线

- 当前由用户指派为实现 Agent，按“单条／强关联 2 项一组 → 跑通 CI → 合入 main”节奏推进 `REV-015～023`。
- `main` 最新合并基线：`eb80f0588b321731bc248c7a08d60063a9624641`（PR #60 合入 `REV-021`、PR #61 合入 `REV-016`+`REV-019`；分支 CI `47122607097` 与 `47203058711` 均 27/27 通过）。
- 当前交接实现分支：`fix/rev-015-ransom-rule-independence`（已变基到 `main` `eb80f058`，实现提交 `25de4030ba03d3b772282b5a406d482798d6257a`；原同代码树 `96cb2c2` CI `47136868229` 重跑后 27/27 通过）。

## 当前结论

- `REV-015～023`：5 项 OPEN（3 P1、2 P2）、4 项 VERIFY（`REV-021`/`REV-016`/`REV-019` 已合入 `main`；`REV-015` 在 `fix/rev-015-ransom-rule-independence` 待合入），详见 [未解决事项](OPEN-ISSUES.md)。
- 累计 23 项 REV：14 项按原条件 CLOSED、4 项 VERIFY、5 项 OPEN；优先级累计 13 项 P1、10 项 P2。
- `REV-015`：已完成 PR-0010／PR-0011 开关与响应独立化及覆盖率逐规则上报（`PolicyStoreService`、`ProtectionStatusService`、`config.go`、`guard.go`/`fileevents.go`/`respond.go`/`protection_status.go`）。
- 55 项 BKL 保持各自状态（`BKL-005`/`010`/`035` 等保持 `IN_PROGRESS`），共 78 个跟踪编号；第 25／26／27 项现场验收仍延期，第 28 项对全新部署为 N/A。

## 本机验证范围

- `REV-015` 变基前已在 Windows 完成 Go `internal/config`/`internal/guard`/`internal/comm`、`GOOS=linux` 交叉编译与 Java `PolicyStoreServiceTest`/`ProtectionCoverageIntegrationTest` 定向测试，CI `47136868229` 全量 27/27 通过；变基到 `eb80f058` 后将重跑定向单测并推远端 CI 后合入 `main`。

## 下一步

1. 推送变基后的 `fix/rev-015-ransom-rule-independence` 跑通 CI 并经 PR 合入 `main`。
2. 基于最新 `main` 推进下一组：**命令组（`REV-020` P1 + `REV-023` P1）** → **进程实例（`REV-022` P1）** → **覆盖展示（`REV-017` P2 + `REV-018` P2）**。

## 同步检查

```sh
git status --short --branch
git branch --show-current
git rev-parse HEAD
git ls-remote origin refs/heads/fix/rev-015-ransom-rule-independence
```
