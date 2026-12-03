# 当前交接状态

更新日期：2026-12-04。产品文档基线：v0.0.4。

## 角色与源码基线

- 当前由用户指派为实现 Agent，按组串行修复 `REV-015～023`。
- `main` 最新合并基线：`3e9cbfd8f157295446946451b5514de58974be55`（PR #60 合入 `REV-021`，合并前精确分支 CI [47122607097](https://github.com/wybroot/alinksec/actions/runs/47122607097) 27/27 通过）。
- 暂缓合并分支：`fix/rev-015-ransom-rule-independence`（`96cb2c2`，`REV-015` 已改并过本机全套单测；[CI 47136868229](https://github.com/wybroot/alinksec/actions/runs/47136868229) 25/27 通过，仅 `linux-native` 受外部 `snapshot.ubuntu.com` 500/502/503 阻塞）。
- 当前交接实现分支：`fix/rev-016-019-audit-atomicity`（基于 `main` `3e9cbfd8`，实现提交 `c30581a0adf9e83d578d427a1b28268310af2079`，涵盖 `REV-016` + `REV-019`，本交接提交后推送并跑远端 CI）。

## 当前结论

- `REV-015～023`：6 项 OPEN（4 P1、2 P2；含 `REV-015` 在独立分支待合并）、3 项 VERIFY（`REV-021` 已合入 `main`；`REV-016`/`REV-019` 在 `fix/rev-016-019-audit-atomicity`），详见 [未解决事项](OPEN-ISSUES.md)。
- 累计 23 项 REV：14 项按原条件 CLOSED、3 项 VERIFY、6 项 OPEN；优先级累计 13 项 P1、10 项 P2。
- `REV-016`：`AuditService.runCritical`/`runCriticalChecked` 将关键写业务与强制审计并入单事务；`CommandService.dispatch` 在活跃事务下转入 `dispatchAfterCommit`；`UpgradeService` 回滚清文件、`LibrarySyncService.retireSource` 提交后推；收敛 Protect/Hosts/Upgrade/Virus/Fix/Notify/Library/Log/Users/Auth 审计与 `UserService` 保存点语义。
- `REV-019`：移除 `AuditFilter` `finally` 中 `return`，改为捕获并原样抛出 `downstreamError`，保留单条/零重复审计、`AuditPersistenceException` suppressed 与 `DispatcherType.ERROR` 跳过。
- 55 项 BKL 保持各自状态（`BKL-035` 保持 `IN_PROGRESS`），共 78 个跟踪编号；第 25／26／27 项现场验收仍延期，第 28 项对全新部署为 N/A。

## 本机验证范围

- `alinksec-service`（31/31）、`alinksec-gateway`（`AuditFilterTest` 7/7 共 15/15）、`alinksec-bootstrap`（`AuditReliabilityIntegrationTest`+`ReviewDefectsIntegrationTest`+`LogSearchIntegrationTest`+`UpgradeWatchdogIntegrationTest` 37/37 及 `LibraryGovernanceIntegrationTest`+`BaselinePackageIntegrationTest` 89/89）全部串行通过，`git diff --check` 无错误。
- 本机无 PostgreSQL 与 Linux 容器原生环境，PostgreSQL 事务与全量 27 项检查由远端 CI 验证。

## 下一步

1. 推送 `fix/rev-016-019-audit-atomicity` 跑完整 CI（含 PostgreSQL），27/27 后经 PR 合入 `main`。
2. `snapshot.ubuntu.com` 恢复后重跑 `47136868229` 并合入 `REV-015`；随后开新组推进 `REV-020`+`REV-023`、`REV-022`、`REV-017`+`REV-018`。

## 同步检查

```sh
git status --short --branch
git branch --show-current
git rev-parse HEAD
git ls-remote origin refs/heads/fix/rev-016-019-audit-atomicity
```
