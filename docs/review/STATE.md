# 当前交接状态

更新日期：2026-12-19。产品文档基线：v0.0.4。

## 角色与源码基线

- 2026-12-19 实现 Agent 连续合入 5 个修复批次（PR #78～#82），`main` 最新软件合并基线为 `e6013e1f1551ac4974ebb222435407e459c5e2dc`（PR #82）；5 批合并提交的精确 `main` CI 均已 **27/27 通过**，本地 `main` 已快进对齐 `origin/main`。
  - **PR #78**（`REV-016` 通知测试/重试审计边界与测试编号核对 + Ubuntu 24.04 `sudo` Launchpad SHA256 固定）：合入 `5766337a302ba151ee448d499988a16e05d90251`，分支 CI [50347012147](https://github.com/wybroot/alinksec/actions/runs/50347012147) 27/27、合并后 `main` CI [50351317034](https://github.com/wybroot/alinksec/actions/runs/50351317034) 27/27。
  - **PR #79**（`REV-020`／`REV-023` 已有业务结果收敛、迟到 ACK 保留、旧去重账本兼容、中断升级收尾、开放流升级回执重试及 PostgreSQL CI 补入）：合入 `2b63d700c5e0cc12262861e88b332a5805255b1f`，分支 CI [50352779881](https://github.com/wybroot/alinksec/actions/runs/50352779881) 首轮 27/27、合并后 `main` CI [50359173912](https://github.com/wybroot/alinksec/actions/runs/50359173912)（重跑 `BKL-044` arm64 瞬态后）27/27。
  - **PR #80**（`REV-015`／`REV-017`／`REV-018` 移动端逐规则覆盖明细与 Linux 登录日志交付受阻/停滞降级就绪）：合入 `ebfa72f9e50083bc887435bbce99acac5b5444b9`，分支 CI [50359859595](https://github.com/wybroot/alinksec/actions/runs/50359859595) 27/27、合并后 `main` CI [50369980668](https://github.com/wybroot/alinksec/actions/runs/50369980668) 首轮 27/27。
  - **PR #81**（`REV-024`～`REV-027` 取证 120s 心跳时钟校验、基线上游信任配置一致判定、SCAP 系统版本适用性与说明、弱口令覆盖受控分页与过期详情一致）：合入 `7c881bccb0b067c3d9396728cb8477ba8d00b077`，分支 CI [50370867313](https://github.com/wybroot/alinksec/actions/runs/50370867313) 27/27、合并后 `main` CI [50375808880](https://github.com/wybroot/alinksec/actions/runs/50375808880) 27/27。
  - **PR #82**（`REV-022` 主机进程手动终止入口/回执追踪与 Linux `pidfd_open` `ENOSYS` 失败闭合，`BKL-010`/`BKL-020`/`BKL-045` 主机策略版本/特征库版本与更新终态/Agent 资源自适应，`BKL-026` 配置修复派发阶段与迟到成功，`BKL-032` 升级批次与逐主机结果）：合入 `e6013e1f1551ac4974ebb222435407e459c5e2dc`，分支 CI [50380280151](https://github.com/wybroot/alinksec/actions/runs/50380280151) 27/27、合并后 `main` CI [50386884645](https://github.com/wybroot/alinksec/actions/runs/50386884645) 首轮 27/27。
- 历史基线：BKL-051（PR #76 `34325e82`）、BKL-044 诊断（PR #77 `662ec12f`）、BKL-047（PR #75 `e60505c0`）均保留原始范围。

## 当前结论

- 累计 27 项 REV，16 项已 `CLOSED`，**11 项全部处于 `VERIFY`（0 项 `OPEN`）**，待审查 Agent 按各卡关闭条件独立复核关闭（实现 Agent 不直接关闭 `REV-*`）。 [未解决事项](OPEN-ISSUES.md)
- 原 4 项 `OPEN` 页面/API 缺陷（`REV-024`～`REV-027`）已由 PR #81 修复并推进至 `VERIFY`；`REV-015`、`REV-016`、`REV-017`、`REV-018`、`REV-020`、`REV-022`、`REV-023` 均已完成缺口补齐并随 PR #78/#79/#80/#82 合入 `main`，状态保持 `VERIFY`。
- 主机详情固定策略版本（`BKL-010`）、逐主机特征库版本与更新状态（`BKL-020`）、Agent 资源自适应退避/采样状态（`BKL-045`）、配置修复派发阶段/超时/迟到成功（`BKL-026`）及升级批次逐主机结果（`BKL-032`）均已随 PR #82 合入 `main` 并补入双库集成测试 `HostCommandVisibilityIntegrationTest`（SQLite + PostgreSQL CI 均通过），保留后续真机/现场及审查复核边界。
- `BKL-044`（Ubuntu 22.04 arm64 `TestNativeIsolationLifecycle` 间歇连通）：已在 PR #77 诊断生效后于 CI `50359173912`（job `155356415780`，产物 `17255845099`）与 `50359859595`（job `155358802582`，产物 `17255391745`）采集到真实失败现场——失败瞬间 `phase=active`、`confirmed=true`、`OUTPUT` 跳转规则在位（`owned_jump_position=1`、`owned deny check=<nil>`）、看护服务运行正常（`NRestarts=0`），但向 `api.github.com:443` 的 TCP 探针仍连通，后续可基于上述产物继续定位内核/netfilter 根因。
- 2026-12-11 历史复核基线保留如下（供对比复验）：
  - 第 1～24 项已按设计核对。 [29 项验收总表](DESIGN-ACCEPTANCE.md#29-项验收总表)
  - REV-019、REV-021 已按原条件 `CLOSED`。
  - `BKL-031`（PR #67）～`BKL-047`（PR #75）已合入 `main`，均保持 `IN_PROGRESS`，保留后续多机/现场验收边界。
  - 第 25／26／27 项仍有现场验收待完成，第 28 项对全新部署为 N/A。

## 已核对的 CI 与本机范围

- `BKL-027` 合并后 `main` CI [47823682587](https://github.com/wybroot/alinksec/actions/runs/47823682587)：SHA `5676566cc8349192b3292be4e87e06765905c910`，已完成，27/27 作业成功。
- `BKL-047` 分支 CI [47829247030](https://github.com/wybroot/alinksec/actions/runs/47829247030)：SHA `3e9327a741878d47e615a4f84751736a0b8dbe16`，已完成，27/27 作业成功；合并后 `main` CI [47835136285](https://github.com/wybroot/alinksec/actions/runs/47835136285)：SHA `e60505c0034ad60bbb4bac4055c1d5fa7413a968`，已完成，27/27 作业成功。
- `BKL-047` 实现阶段的本地串行验证记录保留在 [112 号 §4](../112-全平台数据保留生命周期、容量监控与安全归档清理规范.md#4-合并与交接证据)。
- BKL-051 本地复核通过 20 项文档检查，新检查可检出 SQLite 注册表遗漏 `V045`。第六批通过的 13 项发布门禁、架构与模拟附件测试仍对应原提交 `f11031c`。真实 GitHub Release 附件和现场环境未重新验收。
- BKL-051 的 `dc825da` 曾因 Ubuntu 快照源下载失败停在 25/27。修正后的 `1cd0341` 使用 Launchpad 原版本包并校验固定 SHA256，两种架构的 rsyslog 和 APT 原生检查通过。分支和 PR 最终均为 27/27。 [早期失败](https://github.com/wybroot/alinksec/actions/runs/48225159990/attempts/2) · [分支 CI](https://github.com/wybroot/alinksec/actions/runs/48275390623) · [PR CI](https://github.com/wybroot/alinksec/actions/runs/48275405071/attempts/3)
- 合并提交 `34325e8` 的 `main` CI 首次为 26/27，Ubuntu 22.04 arm64 隔离状态校验失败。单独重跑后为 27/27。该现象在 PR 和合并后均出现过，根因待查，归入 BKL-044。 [首次运行](https://github.com/wybroot/alinksec/actions/runs/48290336475/attempts/1) · [复验结果](https://github.com/wybroot/alinksec/actions/runs/48290336475/attempts/2) · [系统验收记录](../76-系统适配与规模验收.md#原生稳定性回归)
- BKL-044 的诊断分支 `f372809` 和 PR #77 的 `6bc3933` 首轮 CI 均为 27/27。合并提交和 PR 验证用的合并快照 `68ecd807` 仅有 Markdown 差异。两轮 Ubuntu 22.04 amd64 与 arm64 原生验收均通过，仍待采集异常现场证据。 [分支 CI](https://github.com/wybroot/alinksec/actions/runs/48493783068) · [PR CI](https://github.com/wybroot/alinksec/actions/runs/48497254524)

## 下一步

1. 审查 Agent 基于 `main` `e6013e1f`（PR #78～#82，全部 27/27 CI 通过）逐项复核并决定关闭 `REV-015`、`REV-016`、`REV-017`、`REV-018`、`REV-020`、`REV-022`、`REV-023`、`REV-024`、`REV-025`、`REV-026`、`REV-027` 以及 `BKL-010`/`BKL-020`/`BKL-026`/`BKL-032`/`BKL-045` 对应控制台与双库场景。 [未解决事项](OPEN-ISSUES.md)
2. `BKL-044` 结合新采集的 Ubuntu 22.04 arm64 诊断产物（`17255845099`、`17255391745`）继续定位隔离规则生效瞬间业务 TCP 探针仍连通的根因。
3. 第 25～27 项现场验收按用户决定延期，第 28 项在当前全新部署范围不适用；后续版本发布与生产部署需等待用户独立指示。 [现场交付条件](../80-发版准备与现场交付.md#现场待验收记录)

## 同步检查

```sh
git status --short --branch
git branch --show-current
git rev-parse HEAD
git fetch origin
git rev-list --left-right --count HEAD...origin/main
git ls-remote origin refs/heads/main
```
