# 当前交接状态

更新日期：2026-12-04。产品文档基线：v0.0.4。

## 角色与源码基线

- 当前由用户指派为实现 Agent，按“单条／强关联 2 项一组 → 跑通 CI → 合入 main”节奏推进 `REV-015～023`。
- `main` 最新合并基线：`31f29d46c9f9d3fb8700892a301d5ebb29c882d2`（PR #60 合入 `REV-021`、PR #61/#62 合入 `REV-016`+`REV-019`、PR #63 合入 `REV-015`、PR #64 合入 `REV-020`+`REV-023` + MSRC 格式兼容；`main` CI `47237180657` 27/27 通过）。
- 当前交接实现分支：`fix/rev-022-process-instance-binding`（实现提交 `c919817`，待推远端跑通 27/27 CI 并经 PR 合入 `main`）。

## 当前结论

- `REV-015～023`：2 项 OPEN（`REV-017` P2、`REV-018` P2）、7 项 VERIFY（`REV-021`/`REV-016`/`REV-019`/`REV-015`/`REV-020`/`REV-023` 已合入 `main`；`REV-022` 在 `fix/rev-022-process-instance-binding` 待合并），详见 [未解决事项](OPEN-ISSUES.md)。
- 累计 23 项 REV：14 项按原条件 CLOSED、7 项 VERIFY、2 项 OPEN；优先级累计 13 项 P1、10 项 P2（全部 P1 已完成实现）。
- `REV-022`：已补全 `process_action_contract=1`、`process_create_time_ms`、`dispatch_deadline_unix_ms`、`V041` 迁移、派发/重推/Agent 实例三段重验、Linux `pidfd` 与 Windows 句柄核验终止及 UI 启动时间展示。
- 55 项 BKL 保持各自状态（`BKL-005`/`010`/`035` 等保持 `IN_PROGRESS`），共 78 个跟踪编号；第 25／26／27 项现场验收仍延期，第 28 项对全新部署为 N/A。

## 本机验证范围

- Go：`internal/guard`（`TestKillProcessInstanceVerifiesIdentityAndPreventsTOCTOU` 等）、`internal/collector`、`internal/comm`（`TestExecuteProtectAction*`/`TestPersistentDedup*`）及 `GOOS=linux GOARCH=amd64 go vet` 通过。
- Web：`node --test test/*.test.js` 23/23 通过。
- Java SQLite：`AssetServiceTest`/`ProtectRuleServiceTest`/`ProtectControllerTest`（7/7）、`ProcessInstanceKillIntegrationTest`（2/2）、`SqliteDatabaseIntegrationTest`（13/13）、`AuditReliabilityIntegrationTest`（4/4）与 `CommandReliabilityIntegrationTest`（8/8）通过；PostgreSQL 迁移（41 项）及完整 27 项交远端 CI。

## 下一步

1. 推送 `fix/rev-022-process-instance-binding` 跑通 27/27 CI 后经 PR 合入 `main`。
2. 基于最新 `main` 推进最后一组：**覆盖展示（`REV-017` P2 + `REV-018` P2）**。

## 同步检查

```sh
git status --short --branch
git branch --show-current
git rev-parse HEAD
git ls-remote origin refs/heads/fix/rev-022-process-instance-binding
```
