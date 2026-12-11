# 当前交接状态

更新日期：2026-12-11。产品文档基线：v0.0.4。

## 角色与源码基线

- BKL-051 本批文档核对完成，经 PR #76 合入 `main` `34325e8240b6a16fa0dfb7441d1be41e91c67e6d`。已验证的分支提交为 `1cd034125087430164f8e7c12ed02a75ec797e6a`，与合并提交的文件树相同。 [PR #76](https://github.com/wybroot/alinksec/pull/76)
- BKL-044 诊断已通过 PR #77 合入 `main` `662ec12f1c947b4159489681ffa5ed1ac97649e0`。合并只增加 Linux 原生测试失败时的状态记录。该提交的 `main` CI 首轮 27/27 通过，本地 `main` 已快进，后续交接提交只更新 Markdown。 [PR #77](https://github.com/wybroot/alinksec/pull/77) · [合并后 CI](https://github.com/wybroot/alinksec/actions/runs/48501457626)
- `main` 最新软件合并基线为 `e60505c0034ad60bbb4bac4055c1d5fa7413a968`（PR #75，BKL-047）。REV-015～023 的复核基线见各项卡，与已验证的 `662ec12` 仅有 Markdown 差异。
- 按用户本轮指示，审查增量先在本机提交，待用户指定时再统一同步。远端本轮起点为 `af5a3dd`。

## 当前结论

- 第 1～24 项已按设计核对。双库与 Chromium 实测确认，主机详情显示固定策略版本，列表和详情均缺逐主机特征库版本，详情只查询整机 CPU 和内存。 [29 项验收总表](DESIGN-ACCEPTANCE.md#29-项验收总表) · [主机详情实测](DESIGN-ACCEPTANCE.md#主机详情的版本与资源状态)
- 累计 27 项 REV，16 项按原条件 `CLOSED`、7 项 `VERIFY`、4 项 `OPEN`。优先级累计 13 项 P1、14 项 P2。 [未解决事项](OPEN-ISSUES.md)
- REV-024～027 已在精确 CI 前端构建上用 Chromium 和模拟响应复现，均为 `OPEN`。 [浏览器记录](evidence/2026-12-10-page-scenarios.md)
- REV-016 保持 `VERIFY`。SQLite 和 PostgreSQL 均复现测试通知已接收、接口因审计失败报拒绝。浏览器可再次发送，投递列表无法核对原结果。 [补证与验收条件](issues/REV-016.md#2026-12-11-通知测试审计失败实测)
- REV-015／017 保持 `VERIFY`。四个原生环境的勒索规则独立回归已过。Chromium 用同一份响应核对，桌面可查看六条规则的状态和动作，640 和 390 CSS 像素下仅显示引擎汇总。 [规则独立复核](issues/REV-015.md#2026-12-10-独立规则与覆盖展示复核) · [浏览器记录](issues/REV-017.md#2026-12-10-桌面与移动端浏览器补证)
- REV-018 保持 `VERIFY`。本地受控验证确认，批次被拒后游标不推进，登录引擎仍为就绪。SQLite 和 PostgreSQL 均标为有效，桌面和手机也无受阻提示。恢复后以原事件标识交付一次。 [补证与验收条件](issues/REV-018.md#2026-12-11-批次拒绝与页面回显)
- BKL-026 已用双库接口和 Chromium 核对配置修复。排队到执行的状态无法区分，回滚结果可见。未派发与运行中超时均显示「未完成」。迟到成功可在明细查看，列表仍显示「部分失败」且失败数为 0。 [进度回显](backlog/BKL-026.md#2026-12-11-配置修复从排队到完成的页面回显) · [终态与复验条件](backlog/BKL-026.md#2026-12-11-配置修复回滚超时与迟到结果)
- BKL-032 批次回显已在双库接口和 Chromium 实测。四条命令入队后页面提示已下发四台，其中一台离线仍待派发。刷新后的版本分布无法区分逐台的成功、回退和待人工检查。 [验证记录](backlog/BKL-026.md#2026-12-11-升级批次的派发与逐主机结果)
- REV-019 已 `CLOSED`。过滤器保留原异常，成功路径与错误派发均无重复审计。过滤器单测 7/7，SQLite 与 PostgreSQL 集成测试各 4/4。 [关闭证据](issues/REV-019.md#2026-12-10-关闭复核)
- REV-021 已 `CLOSED`。服务端和 Linux 双架构、Windows Server 2022／2025 的 Agent 均通过单进程处置边界回归。实例复用和命令过期由 REV-022 单独验收。 [关闭证据](issues/REV-021.md#2026-12-10-关闭复核)
- REV-022 保持 `VERIFY`。双库和四个原生环境的记录型回归已过。浏览器确认主机进程缺人工处置入口，Linux 兼容路径及实际执行终态待验。 [验收记录](issues/REV-022.md#2026-12-11-进程实例与人工处置入口复核)
- REV-020 保持 `VERIFY`。病毒扫描缩短剩余时限后可重推，实际只扫描一次。若扫描结果先入库，重推检查会把命令标为失败，补传成功回执后仍失败。升级中断后的已接收状态和旧账本兼容也有缺口。 [扫描联调](issues/REV-020.md#2026-12-11-病毒扫描剩余时限与迟到回执实测) · [升级中断实测](issues/REV-020.md#2026-12-11-升级专用事务建立前的重推与中断) · [旧账本实测](issues/REV-020.md#2026-12-11-旧去重账本兼容实测)
- REV-023 保持 `VERIFY`。命令可靠性测试在 PostgreSQL 原版夹具上未能运行，临时适配后 8/8 通过。配置修复成功而最终 ACK 延迟时，服务端重推可把命令记为失败。 [修复状态复核](issues/REV-023.md#2026-12-11-派发与结果收敛复核)
- `BKL-031`（PR #67）、`BKL-039`（#68）、`BKL-042`（#69）、`BKL-048`（#70）、`BKL-055`（#71）、`BKL-038`（#72）、`BKL-037`（#73）、`BKL-027`（#74）、`BKL-047`（#75）已合入 `main`，均保持 `IN_PROGRESS`，保留后续多机/现场验收边界。
- `BKL-047`：迁移 `V045`、全平台保留清理、归档与引用保护、健康巡检 `retention` 域、管理接口与前端面板、Compose 日志轮转已合并；实现与验证证据见 [112 号](../112-全平台数据保留生命周期、容量监控与安全归档清理规范.md)。大规模长周期归档吞吐待现场验收。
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

1. 优先核对 REV-016 的通知审计边界、BKL-026 的处置结果和 REV-018 的采集失效回显。逐主机状态与 REV-024～027 页面缺陷按各自关闭条件跟踪。 [未解决事项](OPEN-ISSUES.md)
2. BKL-044 继续收集 Ubuntu 22.04 arm64 首轮失败的租约、规则和看护状态。第 25～27 项的现场验收按用户决定延期，第 28 项在当前全新部署范围不适用。 [现场交付条件](../80-发版准备与现场交付.md#现场待验收记录)
3. 第 29 项的 v0.0.4 发布记录已和精确源码及 CI 核对。后续候选的成品验证按 BKL-054 跟踪。 [发布与交接证据](DESIGN-ACCEPTANCE.md#29-项验收总表)
4. REV-020 继续联调特征库更新和软件包修复。复验扫描结果先入库时的命令终态，以及已接收后中断的升级状态。 [扫描验收条件](issues/REV-020.md#2026-12-11-病毒扫描剩余时限与迟到回执实测) · [升级验收条件](issues/REV-020.md#2026-12-11-升级专用事务建立前的重推与中断)

## 同步检查

```sh
git status --short --branch
git branch --show-current
git rev-parse HEAD
git fetch origin
git rev-list --left-right --count HEAD...origin/main
git ls-remote origin refs/heads/main
```
