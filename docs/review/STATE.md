# 当前交接状态

更新日期：2026-12-05。产品文档基线：v0.0.4。

## 角色与源码基线

- 当前由用户指派为实现 Agent，已完成 `REV-015～023`（全部 9 项已合入 `main` 并进入 `VERIFY` 待审），现从 `main`（`b5e15747eccec859aac9ccd85587db4579eab6b3`）拉出分支 `feat/bkl-031-identity-lifecycle` 推进 `BKL-031`。
- `main` 最新合并基线：`b5e15747eccec859aac9ccd85587db4579eab6b3`（PR #60 `REV-021`、PR #61/#62 `REV-016`+`REV-019`、PR #63 `REV-015`、PR #64 `REV-020`+`REV-023`、PR #65 `REV-022` `main` CI `47275256664` 通过、PR #66 `REV-017`+`REV-018` 分支 CI `47276177812` 27/27 通过并已合入；`main` CI `47536503613` 中 26/27 通过，仅 `vendor-advisories` 因外部上游 `security-tracker.debian.org/tracker/data/json` 暂只返回 46 个包而失败，待上游恢复后重跑）。
- 当前实现分支：`feat/bkl-031-identity-lifecycle`（推进 `BKL-031` 统一 Agent 身份生命周期、在线换证、吊销、恢复与 CA/JWT 轮换，见 [104 号](../104-Agent身份生命周期、换证吊销与密钥轮换契约.md)）。

## 当前结论

- `REV-015～023`：0 项 OPEN、9 项 VERIFY（已全部合入 `main`），详见 [未解决事项](OPEN-ISSUES.md)。
- 累计 23 项 REV：14 项按原条件 CLOSED、9 项 VERIFY、0 项 OPEN；优先级累计 13 项 P1、10 项 P2。
- `REV-017`+`REV-018`：PR #66 已合入 `main`（`b5e15747eccec859aac9ccd85587db4579eab6b3`），分支 CI `47276177812` 27/27 通过；`main` CI `47536503613` 除上述外部 Debian 上游源异常外其余 26 项全部通过。
- 55 项 BKL 中 `BKL-031` 转为 `IN_PROGRESS`（`BKL-005`/`010`/`035` 等继续保持 `IN_PROGRESS`），共 78 个跟踪编号；第 25／26／27 项现场验收仍延期，第 28 项对全新部署为 N/A。

## 本机验证范围

- Go：`internal/identity`（`TestNonceFormatAndUniqueness`）与 `internal/comm`（`TestEnsureEnrolledReusesPendingNonceOnRetryAndReEnrollReplacesCerts`、`TestRotateCertCommandGeneratesCSRPersistsCertAndTriggersReconnect`、`TestCommandDigest*`、`TestPersistentDedup*`、`TestExecuteProtectAction*`）全部通过，`GOOS=linux GOARCH=amd64 go vet ./cmd/agent ./internal/identity ./internal/comm` 与 `go test -c ./internal/comm` 通过；真实 Linux/PostgreSQL 集成与跨机 HA 演练交远端 CI。
- Web：`cd web; node --test test/*.test.js`（24/24 通过，含 `test/host-identity.test.js`）。
- Java 单元与 SQLite 集成（Windows 2 GiB 内存下串行）：`CertServiceTest`（6/6）、`AuditFilterTest`（7/7）、`JwtAuthInterceptorTest`（18/18）、`JwtSecretHolderTest`（6/6）、`AgentChannelImplTest`（2/2）、`AgentIdentityLifecycleIntegrationTest`（6/6）+ `SqliteDatabaseIntegrationTest`（13/13，含 `V042` 与 109 表校验）、`AuditReliabilityIntegrationTest` + `ReviewDefectsIntegrationTest`（24/24）、`AgentChannelSecurityIntegrationTest` 核心 4 用例（4/4）全部通过。

## 下一步

1. 推送 `feat/bkl-031-identity-lifecycle` 触发远端 27 项 CI，并在 `security-tracker.debian.org` 恢复完整数据源后完成 `vendor-advisories` 与 `47536503613` 重跑，全部 27/27 通过后再开 PR 并合入 `main`。
2. 由审查 Agent 按各卡验收要求核对 `REV-015～023` 证据并逐项关闭（`VERIFY` → `CLOSED`）。

## 同步检查

```sh
git status --short --branch
git branch --show-current
git rev-parse HEAD
git ls-remote origin refs/heads/feat/bkl-031-identity-lifecycle
```
