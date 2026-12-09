# 当前交接状态

更新日期：2026-12-09。产品文档基线：v0.0.4。

## 角色与源码基线

- BKL-051 的六批文档已在本地复核，修正 TLS 排障、停机快照和数据库迁移说明，仍为 `VERIFY`。工作分支为 `docs/bkl-051-source-contracts`，起点为 `main` `216aa6ec6d2596698f54063345bed78d9b4d1cfd`。
- `main` 最新软件合并基线：`e60505c0034ad60bbb4bac4055c1d5fa7413a968`（PR #75，`BKL-047`）。本轮只核对同步、合并及 CI 证据，逐项源码审查与验收结论仍以对应缺陷卡为准。
- BKL-051 通过草稿 [PR #76](https://github.com/wybroot/alinksec/pull/76) 交接。前一任务分支 `feat/bkl-047-data-retention-lifecycle`（`3e9327a741878d47e615a4f84751736a0b8dbe16`）经 PR #75 合入 `main`，任务分支与合并提交的文件树一致。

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
- BKL-051 本地复核通过 20 项文档检查，新检查可检出 SQLite 注册表遗漏 `V045`。第六批通过的 13 项发布门禁、架构与模拟附件测试仍对应原提交 `f11031c`。真实 GitHub Release 附件和现场环境未重新验收。
- BKL-051 的 `dc825da` 在 [PR CI 第二次运行](https://github.com/wybroot/alinksec/actions/runs/48225159990/attempts/2) 中通过 25/27 作业。两种架构的 rsyslog 夹具在下载 Ubuntu 快照索引时遇到 HTTP 503，未执行原生测试。后续夹具从 Ubuntu Launchpad 获取原版本包并校验固定 SHA256，原生测试结果以该改动对应提交的 CI 为准。

## 下一步

1. BKL-051 待合入并核对相应提交的 CI。进程样本上传和 Agent 本地 CVE 评估分别由 BKL-004、BKL-018 跟踪，现场验收按交付清单记录。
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
