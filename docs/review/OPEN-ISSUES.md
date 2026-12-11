# 未解决事项索引

更新日期为 2026-12-11。源码基线与证据范围见 [STATE.md](STATE.md)。详细事实、修复提交和验收证据见对应单项卡。

| ID | 优先级 | 状态 | 问题与实际影响 |
| --- | --- | --- | --- |
| [REV-015](issues/REV-015.md) | P1 | VERIFY | 四个原生环境的独立开关及动作回归通过。移动端覆盖卡片仍缺两条规则各自的状态和动作。 |
| [REV-016](issues/REV-016.md) | P1 | VERIFY | 双库已复现测试通知已接收、审计失败却报拒绝。再次确认会新发一次，原结果在投递列表不可查。 |
| [REV-017](issues/REV-017.md) | P2 | VERIFY | Chromium 已验证同一响应在桌面展示逐规则明细，在 640 和 390 CSS 像素下只显示引擎汇总。待补移动端逐规则状态、有效动作和原因。 |
| [REV-018](issues/REV-018.md) | P2 | VERIFY | 已复现批次拒绝时双库查询仍标为有效，桌面和手机仍显示就绪。待补受阻原因、恢复及多来源验收。 |
| [REV-020](issues/REV-020.md) | P1 | VERIFY | 同版重试通过。旧去重账本兼容、真实 ACK 丢失和实际集群派发待验。 |
| [REV-022](issues/REV-022.md) | P1 | VERIFY | 排队的手动终止指令不绑定进程实例，可命中复用 PID 的新业务进程（已合入 `main` PR #65 `32e8d8ee`，分支 CI `47269847507` 与合并 CI `47275256664` 27/27 通过，待审） |
| [REV-023](issues/REV-023.md) | P1 | VERIFY | PostgreSQL 临时适配夹具后 8/8 通过。服务端已复现修复任务成功但命令保持失败，实际集群待验。 |
| [REV-024](issues/REV-024.md) | P2 | OPEN | 浏览器已复现心跳过期后仍可选择主机并提交。 |
| [REV-025](issues/REV-025.md) | P2 | OPEN | 浏览器已复现来源页标为有效、候选审核页提示配置已变更。 |
| [REV-026](issues/REV-026.md) | P2 | OPEN | 浏览器已复现 SCAP 测试和正式核查均可提交系统版本不符的主机。 |
| [REV-027](issues/REV-027.md) | P2 | OPEN | 浏览器已复现翻页失败后仍可打开上一页详情，重试成功后切换到正确结果。 |

REV-024～027 的浏览器证据使用精确 CI 的前端构建及模拟 REST 响应。 [操作与结果](evidence/2026-12-10-page-scenarios.md)

共 11 项未关闭，其中 7 项 `VERIFY`、4 项 `OPEN`。REV-015～023 的修复已全部合入 `main`，其中 REV-019 和 REV-021 已按原条件关闭。累计关闭 16 项。 [REV-019 关闭证据](issues/REV-019.md#2026-12-10-关闭复核) · [REV-021 关闭证据](issues/REV-021.md#2026-12-10-关闭复核) · [缺陷总索引](../83-项目复查待修复缺陷.md)

## 既有待办，不重复编号

| ID | 原状态 | 后续关注 |
| --- | --- | --- |
| BKL-008 | OPEN | 四个原生环境的常规文件事件与恢复通过，页面可解释降级。现场目录范围、队列溢出后实际恢复覆盖仍待补证。 [功能验收](DESIGN-ACCEPTANCE.md#文件事件可选引擎与特征库增量) |
| BKL-011 | NEEDS_DECISION | Windows Server 2022／2025 的原生处置与恢复通过。现场 RDP／SMB、外部身份源及其他登录类型按启用范围验收。 [功能验收](DESIGN-ACCEPTANCE.md#本地口令检测与-windows-登录防护) |
| BKL-012 | NEEDS_DECISION | Linux 双架构有限字典和双库结果契约通过。候选及算法更新策略、目标身份源仍待确认。 [功能验收](DESIGN-ACCEPTANCE.md#本地口令检测与-windows-登录防护) |
| BKL-013／014 | OPEN／WAIT_VALIDATION | 受控环境的 ClamAV 和原生 YARA 已核对就绪、任务、失败与结果。交付配置、实际特征效果及业务样本上的限制仍待验。 [功能验收](DESIGN-ACCEPTANCE.md#文件事件可选引擎与特征库增量) |
| BKL-020 | WAIT_VALIDATION | 双库接口能区分离线、重连后仍旧和上报新库。浏览器中列表和详情均未显示库版本，待补版本、更新时间和更新终态。 [功能验收](DESIGN-ACCEPTANCE.md#主机详情的版本与资源状态) |
| BKL-021／022 | OPEN | 原生等保证据在两种 Linux 架构各有 23 项执行异常，Windows Server 2022／2025 各有 2 项。拟交付系统的实际配置与人工证据待验。 [功能验收](DESIGN-ACCEPTANCE.md#合规规则包与-scap-原生核查) |
| BKL-023 | WAIT_VALIDATION | 三平台已核对受控 Profile 的 SCC 实际输出、回执和历史证据，拟交付 Profile 和探针适用性待验。 [功能验收](DESIGN-ACCEPTANCE.md#合规规则包与-scap-原生核查) |
| [BKL-026](backlog/BKL-026.md) | WAIT_VALIDATION | 人工结束进程缺少控制台流程，人工封禁 IP 尚未接通。配置修复的派发阶段无法区分。回滚可查，超时前是否派发仍难判断，迟到成功只在明细中有人工核对提示。 [状态补证](backlog/BKL-026.md#2026-12-11-配置修复回滚超时与迟到结果) |
| BKL-032 | WAIT_VALIDATION | 四个原生环境的升级与回退各 7/7。升级页缺少按批次查看逐主机终态，真实候选的防护兼容性及断电恢复待验。 [功能验收](DESIGN-ACCEPTANCE.md#agent-升级配置恢复与断线补传) |
| BKL-034 | WAIT_VALIDATION | 双库已核对预置原始日志批次在提交前后中断并重放去重。真实断线期间的源轮转、磁盘满和长时积压仍待按产生、接纳、丢弃、入库与检索数量对账。 [功能验收](DESIGN-ACCEPTANCE.md#来源治理与原始日志) |
| BKL-039 | IN_PROGRESS | 双库双架构的冷恢复、新部署与中断续跑通过，已核对旧 Agent 身份和会话。跨主机异地实操及实际负载的 RPO／RTO 待验。 [功能验收](DESIGN-ACCEPTANCE.md#集中取证报表与恢复切换) |
| BKL-040 | NEEDS_DECISION | 完整检查点恢复通过，检查点之间的事务缺少连续回放。需确认允许的数据丢失量和停机时间，以及是否要求 PostgreSQL 连续 WAL 恢复。 [功能验收](DESIGN-ACCEPTANCE.md#集中取证报表与恢复切换) |
| BKL-041 | WAIT_VALIDATION | 同宿主双副本和依赖重启通过。跨宿主、依赖高可用接入、共享卷与入口切换待验。 [功能验收](DESIGN-ACCEPTANCE.md#集中取证报表与恢复切换) |
| BKL-045 | WAIT_VALIDATION | 八次原生资源压力与恢复检查通过。Chromium 实测主机详情只查询整机 CPU 和内存，未显示退避、采样和暂停状态。现场长稳和真实规模待验。 [功能验收](DESIGN-ACCEPTANCE.md#主机详情的版本与资源状态) |
| BKL-054 | WAIT_VALIDATION | 已核对 v0.0.4 历史发布元数据和精确 CI。后续候选的成品与交付验收单独记账。 [29 项验收总表](DESIGN-ACCEPTANCE.md#29-项验收总表) |
| BKL-035 | IN_PROGRESS | 单主机处置的操作者与指令可追踪，规则变更审计缺少策略同步批次与命令关联。 [设计验收](DESIGN-ACCEPTANCE.md#关键审计与告警通知) |
| BKL-037 | IN_PROGRESS | PR #73 已合入，SQLite 告警回执与重试集成测试通过。双库已复现测试发送的审计故障，PostgreSQL 的告警回执与重试专项及真实机器人收信待验。 [设计验收](DESIGN-ACCEPTANCE.md#关键审计与告警通知) |
| BKL-027 | IN_PROGRESS | 已经 PR #74 合入 `main`（`5676566cc8349192b3292be4e87e06765905c910`，合并后 `main` CI `47823682587` 27/27 通过）；200/2000 台规模现场压测待续 |
| BKL-047 | IN_PROGRESS | 已经 PR #75 合入 `main`（`e60505c0034ad60bbb4bac4055c1d5fa7413a968`，合并后 `main` CI `47835136285` 27/27 通过）；全平台八域保留、归档与引用保护等实现及证据见 [112 号](../112-全平台数据保留生命周期、容量监控与安全归档清理规范.md#4-合并与交接证据)，大规模长周期归档待现场验收 |
| BKL-038 | IN_PROGRESS | 已经 PR #72 合入 `main`（`5d05d3379cc1358f01b355126af570a26b1ee577`，分支 CI `47714247784` 27/27 通过）；超大数据规模现场验收待续 |
| BKL-055 | IN_PROGRESS | 已经 PR #71 合入 `main`（`ac141a98b6c969463be5636858ce2538ca6aed70`，CI `47676831518` 27/27 通过）；多发行版与现场效果验收待续 |
| BKL-044～046 | WAIT_VALIDATION | Ubuntu 22.04 arm64 两次首轮均在租约确认后出现业务 TCP 探针连通，两次复验通过。BKL-044 的失败诊断已通过 PR #77 合入，分支、PR 与合并后 CI 首轮均为 27/27。仍待采集异常现场的规则和看护状态证据。实际系统、规模稳定性和现场外部服务仍待验。 [PR #77](https://github.com/wybroot/alinksec/pull/77) · [系统验收记录](../76-系统适配与规模验收.md#原生稳定性回归) |

其他能力与验收事项继续从 [85 号总台账](../85-设计目标覆盖与补齐总台账.md) 按需读取。
