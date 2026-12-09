# 当前交接状态

更新日期：2026-12-09。产品文档基线：v0.0.4。

## 角色与源码基线

- BKL-051 在本地分支 `docs/bkl-051-source-contracts` 进行。起点 `main` `216aa6ec6d2596698f54063345bed78d9b4d1cfd`，首批提交 `64cde39`。第二批核对部署配置、数据库迁移、数据保留与 TLS 恢复，区分 v0.0.4 发布包和当前主线。
- `main` 最新软件合并基线：`e60505c0034ad60bbb4bac4055c1d5fa7413a968`（PR #75，`BKL-047`）。本轮只核对同步、合并及 CI 证据，逐项源码审查与验收结论仍以对应缺陷卡为准。
- BKL-051 本轮变更仅在本机。前一任务分支 `feat/bkl-047-data-retention-lifecycle`（`3e9327a741878d47e615a4f84751736a0b8dbe16`）已推送并经 PR #75 合入 `main`，任务分支与合并提交的文件树一致。

## 当前结论

- `REV-015～023`：0 项 OPEN、9 项 VERIFY（已全部合入 `main`），详见 [未解决事项](OPEN-ISSUES.md)。
- 累计 23 项 REV：14 项按原条件 CLOSED、9 项 VERIFY、0 项 OPEN；优先级累计 13 项 P1、10 项 P2。
- `BKL-031`（PR #67）、`BKL-039`（#68）、`BKL-042`（#69）、`BKL-048`（#70）、`BKL-055`（#71）、`BKL-038`（#72）、`BKL-037`（#73）、`BKL-027`（#74）、`BKL-047`（#75）已合入 `main`，均保持 `IN_PROGRESS`，保留后续多机/现场验收边界。
- `BKL-047`：迁移 `V045`、全平台保留清理、归档与引用保护、健康巡检 `retention` 域、管理接口与前端面板、Compose 日志轮转已合并；实现与验证证据见 [112 号](../112-全平台数据保留生命周期、容量监控与安全归档清理规范.md)。大规模长周期归档吞吐待现场验收。
- 第 25／26／27 项仍有现场验收待完成，第 28 项对全新部署为 N/A。

## 已核对的 CI 与本机范围

- `BKL-027` 合并后 `main` CI [47823682587](https://github.com/wybroot/alinksec/actions/runs/47823682587)：SHA `5676566cc8349192b3292be4e87e06765905c910`，已完成，27/27 作业成功。
- `BKL-047` 分支 CI [47829247030](https://github.com/wybroot/alinksec/actions/runs/47829247030)：SHA `3e9327a741878d47e615a4f84751736a0b8dbe16`，已完成，27/27 作业成功；合并后 `main` CI [47835136285](https://github.com/wybroot/alinksec/actions/runs/47835136285)：SHA `e60505c0034ad60bbb4bac4055c1d5fa7413a968`，已完成，27/27 作业成功。
- `BKL-047` 实现阶段的本地串行验证记录保留在 [112 号 §4](../112-全平台数据保留生命周期、容量监控与安全归档清理规范.md#4-合并与交接证据)。
- BKL-051 第二批本地运行 `python3 -B -m unittest discover -s deploy/tests -p test_documented_defaults.py -v`，11 项通过。`node --test --test-concurrency=1 deploy/tests/deployment-config.test.mjs` 读取 Compose 配置，通过。未启动容器、执行恢复或运行远端 CI。

## 下一步

1. BKL-051 下一批核对防护、扫描和处置文档。进程样本上传和 Agent 本地 CVE 评估分别由 BKL-004、BKL-018 跟踪。
2. 审查 Agent 可按单项卡复核 `REV-015～023`。后续实现从最新已合并 `main` 开始，其他 P2 待办包括 `BKL-008`、`BKL-013`、`BKL-015`。

## 同步检查

```sh
git status --short --branch
git branch --show-current
git rev-parse HEAD
git fetch origin
git rev-list --left-right --count HEAD...origin/main
git ls-remote origin refs/heads/main
```
