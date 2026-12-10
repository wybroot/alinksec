# 当前交接状态

更新日期：2026-12-10。产品文档基线：v0.0.4。

## 角色与源码基线

- BKL-051 本批文档核对完成，经 PR #76 合入 `main` `34325e8240b6a16fa0dfb7441d1be41e91c67e6d`。已验证的分支提交为 `1cd034125087430164f8e7c12ed02a75ec797e6a`，与合并提交的文件树相同。 [PR #76](https://github.com/wybroot/alinksec/pull/76)
- BKL-044 诊断已通过 PR #77 合入 `main` `662ec12f1c947b4159489681ffa5ed1ac97649e0`。合并只增加 Linux 原生测试失败时的状态记录。该提交的 `main` CI 首轮 27/27 通过，本地 `main` 已快进，后续交接提交只更新 Markdown。 [PR #77](https://github.com/wybroot/alinksec/pull/77) · [合并后 CI](https://github.com/wybroot/alinksec/actions/runs/48501457626)
- `main` 最新软件合并基线为 `e60505c0034ad60bbb4bac4055c1d5fa7413a968`（PR #75，BKL-047）。REV-016～019 的复核基线见各项卡，与已验证的 `662ec12` 仅有 Markdown 差异。

## 当前结论

- 功能设计验收首轮核对了关键审计、告警通知与主机隔离。规则变更审计缺少批量同步指令关联，测试通知的提交边界和 PostgreSQL 通知专项待验。主机隔离与恢复通过本轮原生和页面场景。 [场景、证据与验收条件](DESIGN-ACCEPTANCE.md)
- 第二轮核对了防护策略和人工处置。双库策略回显与原生勒索防护回归通过，窄屏缺少逐规则明细，人工结束进程缺少控制台流程，人工封禁 IP 尚未接通。 [场景与验收条件](DESIGN-ACCEPTANCE.md#防护策略生效与人工处置)
- 第三轮核对了漏洞与基线修复。软件包审批与结果复测的双库用例通过，Windows 指定补丁实装待现场验收。基线修复页面会将任务创建提示为 Agent 执行中，归入 BKL-026。 [场景与验收条件](DESIGN-ACCEPTANCE.md#漏洞与基线修复)
- 第四轮核对了 Agent 升级、配置恢复与断线补传。四个原生环境的升级与配置检查通过，双库故障补传通过。升级页缺少逐主机结果，归入 BKL-032 与 BKL-026。 [场景与验收条件](DESIGN-ACCEPTANCE.md#agent-升级配置恢复与断线补传)
- 第五轮核对集中取证、报表、检查点恢复和同宿主双副本切换。新增 REV-024，取证页面可继续选择心跳过期的主机。连续时间点恢复和跨宿主 HA 仍按 BKL-040／041 跟踪。 [场景与验收条件](DESIGN-ACCEPTANCE.md#集中取证报表与恢复切换)
- 第六轮核对来源治理与原始日志。来源冲突处理、公告及指标、日志采集检索与预置批次重放通过所验场景。新增 REV-025，基线上游页将旧信任配置的候选标为有效。 [场景与验收条件](DESIGN-ACCEPTANCE.md#来源治理与原始日志)
- 第七轮核对文件事件、ClamAV、原生 YARA 和特征库增量。原生测试和双库用例支持已验功能。控制台缺少逐主机内置库版本和增量结果，沿用 BKL-020。 [场景与验收条件](DESIGN-ACCEPTANCE.md#文件事件可选引擎与特征库增量)
- 第八轮核对合规规则包与 SCAP。双库人工复核与三平台原生 SCAP 通过所验场景，等保原生结果仍有执行异常。新增 REV-026，SCAP 页面可选择同系统但版本不符的主机。 [场景与验收条件](DESIGN-ACCEPTANCE.md#合规规则包与-scap-原生核查)
- 第九轮核对本地口令检测和 Windows 登录防护。双库、原生与页面所验场景通过。新增 REV-027，弱口令覆盖翻页失败时保留上一页结果。 [场景与验收条件](DESIGN-ACCEPTANCE.md#本地口令检测与-windows-登录防护)
- 累计 27 项 REV，15 项按原条件 `CLOSED`、8 项 `VERIFY`、4 项 `OPEN`。优先级累计 13 项 P1、14 项 P2。 [未解决事项](OPEN-ISSUES.md)
- REV-016 保持 `VERIFY`。双库确认规则和命令在审计写入失败时回滚，通知通道测试发送仍可能在审计拒绝前完成。 [复核与验收条件](issues/REV-016.md#2026-12-10-审查结论)
- REV-017 保持 `VERIFY`。逐规则动作已由 API 返回并接入桌面明细，移动端主机卡片缺少逐规则状态与动作。PR #66 合并后 CI 已复验 27/27。 [复核与验收条件](issues/REV-017.md#2026-12-10-审查结论)
- REV-018 保持 `VERIFY`。Linux 双架构的现有源状态检查通过。静态复核发现，采集管道受阻时仍可能沿用旧的就绪状态。 [复核与验收条件](issues/REV-018.md#2026-12-10-审查结论)
- REV-019 已 `CLOSED`。过滤器保留原异常，成功路径与错误派发均无重复审计。过滤器单测 7/7，SQLite 与 PostgreSQL 集成测试各 4/4。 [关闭证据](issues/REV-019.md#2026-12-10-关闭复核)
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

1. BKL-044 保持 `WAIT_VALIDATION`。分支、PR 和合并后 CI 均通过，Ubuntu 22.04 arm64 未再出现异常。后续原生验收若再次失败，保留租约、规则位置和看护状态记录。根因和现场验收仍待查。 [系统验收记录](../76-系统适配与规模验收.md#原生稳定性回归)
2. REV-016 待补通知测试发送的审计提交边界与故障验收。REV-017 待补移动端逐规则明细并验证 390px 与桌面宽度。REV-018 待补采集受阻与恢复时的状态验收。其余待审项见 [未解决事项](OPEN-ISSUES.md)。其他 P2 待办包括 `BKL-008`、`BKL-013`、`BKL-015`。
3. 补验第 4 项 Agent 资源自适应，核对资源压力、暂停恢复及控制台能否说明采集延后原因，再汇总第 1～24 项的剩余缺口。 [功能设计验收](DESIGN-ACCEPTANCE.md#后续功能验收入口)

## 同步检查

```sh
git status --short --branch
git branch --show-current
git rev-parse HEAD
git fetch origin
git rev-list --left-right --count HEAD...origin/main
git ls-remote origin refs/heads/main
```
