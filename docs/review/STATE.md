# 当前交接状态

更新日期：2026-12-04。产品文档基线：v0.0.4。

## 角色与源码基线

- 当前由用户指派为实现 Agent，按“单条／强关联 2 项一组 → 跑通 CI → 合入 main”节奏推进 `REV-015～023`，全部 9 项现已进入 `VERIFY` 待审。
- `main` 最新合并基线：`32e8d8eee2fa65eb612dfd58931b186167b41098`（PR #60 `REV-021`、PR #61/#62 `REV-016`+`REV-019`、PR #63 `REV-015`、PR #64 `REV-020`+`REV-023`、PR #65 `REV-022` 已合入；`REV-022` 分支 CI `47269847507` 27/27 通过，`main` CI `47275256664` 运行中）。
- 当前实现分支：`fix/rev-017-018-coverage-truthfulness`（实现提交 `1674d08`，待跑通 27/27 CI 后经 PR 合入 `main`）。

## 当前结论

- `REV-015～023`：0 项 OPEN、9 项 VERIFY（`REV-021`/`REV-016`/`REV-019`/`REV-015`/`REV-020`/`REV-023`/`REV-022` 已合入 `main`；`REV-017`+`REV-018` 在 `fix/rev-017-018-coverage-truthfulness` 待合并），详见 [未解决事项](OPEN-ISSUES.md)。
- 累计 23 项 REV：14 项按原条件 CLOSED、9 项 VERIFY、0 项 OPEN；优先级累计 13 项 P1、10 项 P2。
- `REV-017`+`REV-018`：`process`/`file_tamper`/`login` 已独立上报 `rule_actions`，服务端无逐规则映射的多规则引擎严格降回 `unknown`；Linux `login` 引擎接入 `logcollect` 实时状态，无可用源时报告 `unavailable` + `auth_log_*` 具体原因并在前端与规则明细展示。
- 55 项 BKL 保持各自状态（`BKL-005`/`010`/`035` 等保持 `IN_PROGRESS`），共 78 个跟踪编号；第 25／26／27 项现场验收仍延期，第 28 项对全新部署为 N/A。

## 本机验证范围

- Go：`internal/guard`（4/4，含混合规则动作与 `loginMonitor` 源就绪转换）、`internal/comm`（2/2，含 8192B 裁剪对齐）及 `GOOS=linux GOARCH=amd64 go vet` / 测试二进制交叉编译通过；真实 Linux 运行 `logcollect_linux_test.go` 交远端 CI。
- Web：`cd web; node --test test/*.test.js`（23/23 通过，覆盖 `unknown` 与 `auth_log_*` 中文说明）。
- Java SQLite：`ProtectionCoverageIntegrationTest`（4/4）与 `EngineStatusIntegrationTest`（1/1）通过；完整系统及 PostgreSQL 验证交远端 27 项 CI。

## 下一步

1. 推送 `fix/rev-017-018-coverage-truthfulness` 跑通 27/27 CI 后经 PR 合入 `main` 并同步本地 `main`。
2. 由审查 Agent 按各卡验收要求核对证据并逐项关闭（`VERIFY` → `CLOSED`）。

## 同步检查

```sh
git status --short --branch
git branch --show-current
git rev-parse HEAD
git ls-remote origin refs/heads/fix/rev-017-018-coverage-truthfulness
```
