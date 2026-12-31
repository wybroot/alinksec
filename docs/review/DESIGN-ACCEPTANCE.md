# 功能设计验收

2026-12-10 首轮。以 `main` 的 `cf0d0ce` 为审查基线，非 Markdown 文件与 CI 提交 `662ec12f1c947b4159489681ffa5ed1ac97649e0` 一致。原 29 项开发范围见模块计划，模块与待办的对应关系沿用总台账。 [模块计划](../19-模块完善计划.md) · [29 项映射](../85-设计目标覆盖与补齐总台账.md#原-29-项模块逐项映射) · [基线 CI](https://github.com/wybroot/alinksec/actions/runs/48501457626)

2026-12-29 补记。第 14 项的主机选择结论保留首轮范围，后续本地修复及验证见 [REV-026](issues/REV-026.md#2026-12-29-本地复核与补充修复)。后续改动已随 PR #101 合入主线。2026-12-30 已[复核关闭选机缺陷](issues/REV-026.md#2026-12-30-关闭复核)，现场 Profile 验收仍由 BKL-023 跟踪。

2026-12-31 补记。下表保留首轮现象。[逐规则动作](issues/REV-017.md#2026-12-31-关闭复核)已通过三种宽度和双库复核。[取证选机](issues/REV-024.md#2026-12-31-关闭复核)补齐心跳过期和恢复的独立回放。[分页重试](issues/REV-027.md#2026-12-31-关闭复核)已关闭。

## 关键审计与告警通知

2026-12-31 补记。下表保留首轮结果。[REV-016](issues/REV-016.md#2026-12-31-关闭复核) 已关闭。SQLite、PostgreSQL 17 和本地回环接收端验证了审计拒绝时零投递、按记录重试与回执核对。双副本另验命令与手动清理的拒绝和恢复。浏览器模拟接口回放覆盖响应丢失后的重查。第 27 项真实机器人收信仍延期。

本轮从管理员查看审计和告警通道的使用场景出发，核对入口、持久化、外部投递与结果回显。审计要求来自总体架构及 BKL-035，通知要求来自 BKL-037，真实机器人收信纳入第 27 项。 [总体架构](../01-总体架构与技术选型.md) · [审计设计](../103-关键动作可靠审计与命令操作者关联.md) · [通知设计](../110-Webhook业务回执校验、限流退避与失败可见性规范.md)

| 用户场景与要求 | 实际表现与判定 | 余项及验收条件 |
| --- | --- | --- |
| 管理员执行单主机处置，应能从审计查到操作者、目标和关联指令，并区分 HTTP 成功与业务拒绝。 | **覆盖所验场景。** SQLite 与 PostgreSQL 集成测试核对同一指令的 `issued_by`、审计 `command_id` 及目标，并断言 HTTP 200 的业务拒绝落为失败记录。前端检查通过业务结果与审计写失败提示。 [后端断言](../../server/alinksec-bootstrap/src/test/java/com/alinksec/bootstrap/AuditReliabilityIntegrationTest.java#L289) · [前端检查](../../web/test/audit-log.test.js) | 真实浏览器的筛选与查询交互待验。 |
| 修改一条防护规则，应能从审计追到该次变更触发的策略同步指令。 | **部分达到。** `policy_sync` 指令保留操作人。修改规则的审计使用静态元数据，未关联批次或命令 ID。在线主机的同步指令分别生成，审计页无法把它们归到同一次修改。 [规则入口](../../server/alinksec-gateway/src/main/java/com/alinksec/gateway/rest/ProtectController.java#L99) · [在线下发](../../server/alinksec-service/src/main/java/com/alinksec/service/protect/PolicyStoreService.java#L221) | BKL-035。用两台在线主机验证一次规则变更可从审计定位对应策略版本和全部目标指令。按任一指令也可查回同一次变更，两次连续修改应能区分。 |
| 关键操作被审计拒绝时，规则、命令及外部动作的实际结果应与拒绝一致。 | **部分达到。** 双库测试验证规则回滚且发送器未被调用。通知测试也在双库复现，接收方先确认接收，接口因审计失败随后报拒绝，投递列表无测试记录。 [规则回滚断言](../../server/alinksec-bootstrap/src/test/java/com/alinksec/bootstrap/AuditReliabilityIntegrationTest.java#L382) · [通知测试实测](issues/REV-016.md#2026-12-11-通知测试审计失败实测) | REV-016。验收审计提交失败时零投递，提交成功后可按测试编号查询结果。实际集群的审计失败场景待验。 |
| 管理员能区分通知接受、业务拒绝、限流和重试耗尽，可查询失败原因并人工重试。 | **SQLite 所验场景通过。** 集成测试以本地 HTTP 接收端验证业务拒绝、429 退避、最终接受、耗尽查询和人工重试复用同一幂等键。页面已有状态、原因和重试入口，前端检查通过入口与参数。 [服务集成测试](../../server/alinksec-bootstrap/src/test/java/com/alinksec/bootstrap/WebhookReceiptIntegrationTest.java) · [页面](../../web/src/views/System.vue#L77) | BKL-037。当前 PostgreSQL 专项未执行同一通知测试类，且页面交互尚待浏览器实测。第 27 项真实机器人接收依原现场计划验收。 |

本地执行 `node --test --test-concurrency=1 web/test/audit-log.test.js web/test/notify-receipt.test.js`，6/6 通过。核对精确 CI 日志，审计集成测试 SQLite 与 PostgreSQL 各 4/4，SQLite 通知集成测试 2/2，回执解析单测 4/4。 [SQLite 日志](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503797) · [PostgreSQL 日志](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503757)

### 审计筛选与升级选机复核

2026-12-29，用户委托开发与自测。范围为自有 ALinkSec、测试机器与存储，核对前端查询结果、选机准确性和开发预览文件完整性。首轮表格保留历史结论。本次沿用 #83 的策略同步查询接口，未改变接口、数据库、权限或升级协议。

- [PR #103](https://github.com/wybroot/alinksec/pull/103) 从 `19785b6` 集成旧功能分支 `e46453d`，保留 #101 分页选机和确认步骤。分支 `feat/audit-trace-upgrade-targets` 已推送并合入。核对 `16e594d` 与合并提交 `4abc6c6` 的树均为 `29d4099c4615a584985b5fa5000dc9267175ecf6`，两者 GitHub Actions 运行次数均为零。
- 前端串行运行 `node --test --test-concurrency=1 test/*.test.js` 共 69 项通过，Vite 生产构建成功。第一次 Chromium 截图因图形环境初始化失败而退出，清除测试进程的显示环境变量后重跑。最终 [生产包浏览器回归](../../web/test/review-acceptance-browser.mjs) 22 个模拟接口场景通过，无页面异常或意外请求。覆盖组合条件、分页、业务失败、重试、迟到响应、批次正查与单条指令反查、390 像素宽卡片及升级 ID 精确核对、去重、移除和确认。
- 仅更新局域网开发预览 Web。按本机构建核对系统页及 JS、CSS 字节，按已有清单核对 9 份新旧归档 SHA-256 和原 CA，任一不一致则回退 Web。HTTPS、明文跳转、健康接口和安装包核对通过。未向实际主机派发指令。
- BKL-035 保持 IN_PROGRESS，真实长期留存与全接口演练待验。BKL-032 保持 WAIT_VALIDATION，[升级选机边界](../55-Agent升级看护与自动回退.md) 见操作说明。未重新运行双库后端集成，浏览器模拟响应不代替真实平台、断电恢复或现场验收。

## 主机隔离与失联恢复

原模块第 2 项要求控制台能够确认隔离生效、失联后由本机看护撤销，并按实际恢复结果显示状态。`662ec12` 的 Linux amd64、Linux arm64、Windows Server 2022 和 2025 原生产物各 11/11，通过 10 秒租约、业务 IPv4 阻断、手动解除、失联和 Agent 停止后的恢复，以及结果补报。生产前端在双架构 CI 中使用捕获的数据库响应，验证解除待确认、失败与已自动解除的状态。 [隔离设计](../56-主机隔离租约与失联撤销.md) · [Linux amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381707143) · [Linux arm64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16380969755) · [Windows Server 2022](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381086354) · [Windows Server 2025](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381921429) · [页面用例](../../web/test/isolation-browser.mjs)

所验的隔离和恢复流程达到设计要求。真实 IPv6 外网流量、整机断电和目标系统适配继续按现场条件验收。Ubuntu 22.04 arm64 历史间歇异常保留在 BKL-044。 [原生异常与验收边界](../76-系统适配与规模验收.md#原生稳定性回归)

## 防护策略生效与人工处置

2026-12-31 补记。下表保留初次核对结果。[逐规则动作](issues/REV-017.md#2026-12-31-关闭复核)和[登录日志源状态](issues/REV-018.md#2026-12-31-关闭复核)已通过本地复核。BKL-010 整体仍待验。

2026-12-10 第二轮以 `main` 的 `38c6185` 为基线。该提交与 `662ec12` 仅有 Markdown 差异。按原设计核对配置保存、本地防护、人工指令和控制台结果。 [总体设计 §5.4](../01-总体架构与技术选型.md#54-实时防护链路低延迟要求) · [指令状态](../02-通信协议设计.md#3-指令可靠性设计) · [逐主机覆盖契约](../102-逐主机防护策略应用与引擎覆盖状态.md)

| 用户场景与设计要求 | 实际表现与判定 | 余项及验收条件 |
| --- | --- | --- |
| 保存策略后能判断每台主机实际应用的版本和逐规则生效动作。 | **部分达到。** Agent 回报应用结果，双库服务测试覆盖失败、滞后、离线、过期和同一引擎混合动作。桌面能展开逐规则状态与动作，窄屏主机卡片只显示引擎汇总。主机详情在实际策略版本变化后仍显示固定值。 [双库断言](../../server/alinksec-bootstrap/src/test/java/com/alinksec/bootstrap/ProtectionCoverageIntegrationTest.java) · [窄屏证据](issues/REV-017.md#2026-12-10-审查结论) · [主机详情实测](#主机详情的版本与资源状态) | BKL-010、REV-017／018。核对主机详情与实时防护的实际应用版本、桌面与窄屏逐规则结果，以及登录日志采集受阻与恢复。 |
| 勒索规则在 Agent 本地按配置处理，结束进程需要可信的写入者证据和进程身份。 | **原生回归通过。** Linux 双架构 fanotify 与 Windows Server 2022／2025 ETW 的原生检查均通过，覆盖写入者归因与安全响应。 [设计 §2](../05-扩展能力设计.md#2-勒索诱饵防护) · [Linux amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503633) · [Linux arm64](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503782) · [Windows 2022](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503241) · [Windows 2025](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503651) | BKL-043／055。诱饵响应小于 3 秒的目标以及现场业务兼容性仍按各自范围验收。 |
| 操作员能人工结束目标进程，并看到这次指令的最终结果。 | **部分达到。** SQLite 与 PostgreSQL 的记录型回归覆盖实例绑定和旧 Agent 拒绝。Chromium 显示进程启动时间，缺失时报「未上报」，进程行仍缺人工处置入口和命令结果。告警页提供标记和忽略。 [处置接口](../../server/alinksec-gateway/src/main/java/com/alinksec/gateway/rest/ProtectController.java#L118) · [双库与浏览器复核](issues/REV-022.md#2026-12-11-进程实例与人工处置入口复核) | BKL-026／REV-022。核对目标选择、接收、执行、实例变化导致拒绝和超时待确认，按同一指令编号核对结果。 |
| 操作员能手动封禁 IP 并查看处置结果。 | **未达到。** 总体设计列有人工 IP 封禁。当前登录防护的 IP 封禁由已生效的规则触发，手动处置接口和 Agent 指令分支尚未接通此功能。 [总体要求](../01-总体架构与技术选型.md#54-实时防护链路低延迟要求) · [服务端动作](../../server/alinksec-service/src/main/java/com/alinksec/service/protect/ProtectRuleService.java#L123) · [Agent 动作](../../agent/internal/comm/comm.go#L1076) | BKL-026。按设计补齐手动入口和结果回显后，核对权限、授权目标、执行与解除、失联和失败结果。人工处置端到端小于 1 秒按 BKL-043 核对。 |

本地运行防护配置、覆盖和指令面板前端测试，9/9 通过。`662ec12` 的 `ProtectionCoverageIntegrationTest` 在 SQLite 和 PostgreSQL 各 4/4 通过，SQLite 的 `ProcessInstanceKillIntegrationTest` 2/2 通过。 [SQLite 与 Agent 日志](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503797) · [PostgreSQL 日志](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503757)

## 漏洞与基线修复

2026-12-10 第三轮以 `main` 的 `99ad630` 为基线，与 `662ec12` 仅有 Markdown 差异。验收从选定目标开始，核对适用性、审批、排队、执行和复测。 [软件包修复设计](../51-漏洞覆盖历史与审批派发闭环.md) · [扩展能力 §3](../05-扩展能力设计.md#3-漏洞一键修复) · [Windows 更新设计](../62-Windows更新发现与自动修复.md)

| 用户场景与设计要求 | 实际表现与判定 | 余项及验收条件 |
| --- | --- | --- |
| 在漏洞列表选择适用的软件包，交由指定账号审批并在维护窗口执行。 | **所验场景达到。** SQLite 与 PostgreSQL 各通过 25 项工作流测试，覆盖审批、并发去重、窗口、取消、复核撤回和包字节变化。生产页面回归确认旧 Agent、过期规则与冲突证据会阻断修复。 [工作流断言](../../server/alinksec-bootstrap/src/test/java/com/alinksec/bootstrap/VulnerabilityWorkflowIntegrationTest.java) · [页面场景](../../web/test/vulnerability-provenance-browser.mjs) | 目标系统的真实补丁、业务健康与回退演练按 BKL-024 验收。 |
| 安装后能区分已复核、失败或待重启，并在后续采集仍发现旧版本时保留原处置历史。 | **软件包结果处理达到所验范围。** 结果处理需要 Agent 确认安装后身份与完整版本。双库用例核对未复核结果、重复结果、再次发现受影响版本及历史关联。Windows 的双库各 8 项集成测试、双架构生产页面和两版原生 WUA 受控安装均通过，待重启与待复核有单独状态。 [结果处理](../../server/alinksec-service/src/main/java/com/alinksec/service/fix/FixResultService.java) · [Windows 2022](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503241) · [Windows 2025](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503651) | 指定 WSUS／Windows Update 补丁实际安装并重启后的复核保留现场验收，见 BKL-024 和第 27 项。 |
| 从基线不合格的项目发起配置修复，看到排队、Agent 执行、复核或回滚。 | **部分达到。** 双库接口和 Chromium 实测，提交后尚未派发就提示「Agent 执行中」，列表和明细也无法区分派发阶段。修复成功和回滚结果可查。超时前有无派发均显示「未完成」，迟到成功只在明细中有人工核对提示。 [进度回显](backlog/BKL-026.md#2026-12-11-配置修复从排队到完成的页面回显) · [终态回显](backlog/BKL-026.md#2026-12-11-配置修复回滚超时与迟到结果) | BKL-026 跟踪派发阶段、超时前是否派发和迟到结果的回显。REV-023 的实际集群专项仍待验。 |

本地 `node --test --test-concurrency=1 web/test/vulns.test.js` 通过 5/5。精确 CI 的 SQLite 基线包测试 78/78，基线并发报告测试在 SQLite 和 PostgreSQL 各 1/1。生产浏览器的基线包审核与混合系统选模通过。基线配置修复提示的判定来自源码与现有离线用例，本轮未重跑该页面场景。 [SQLite、Agent 与页面日志](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503797) · [PostgreSQL 日志](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503757)

## Agent 升级、配置恢复与断线补传

2026-12-10 第四轮以 `main` 的 `49d75b0` 为基线，与 `662ec12` 仅有 Markdown 差异。核对原生服务恢复、控制台结果及业务上报持久回执。 [升级设计](../55-Agent升级看护与自动回退.md) · [配置恢复设计](../57-Agent配置防篡改与可信恢复.md) · [断线补传设计](../58-Agent资源自适应与有界补传.md)

| 用户场景与设计要求 | 实际表现与判定 | 余项及验收条件 |
| --- | --- | --- |
| 灰度升级后确认每台主机生效或回退，失败时能判断是否需要人工处理。 | **原生流程通过，控制台结果待补。** Linux amd64、Linux arm64、Windows Server 2022 和 2025 各 7/7。双库接口和 Chromium 实测显示，四条命令入队后页面提示已下发四台，其中一台离线仍待派发。刷新后仅有版本分布，无法核对本批次的逐台结果。 [双库接口与浏览器](backlog/BKL-026.md#2026-12-11-升级批次的派发与逐主机结果) | BKL-032 与 BKL-026。按批次回显等待派发、成功、回退和需人工处理。候选的防护兼容性与整机断电恢复保留验收。 |
| 本地配置或策略副本异常时继续使用可信内容，重启后保留身份并补报恢复事件。 | **原生所验范围通过。** 四个原生环境各 13/13。结果覆盖在线副本恢复、异常副本下重启、离线留存与稳定事件重放，认证身份保持不变。 [配置恢复设计与事件](../57-Agent配置防篡改与可信恢复.md#事件与保留边界) | 控制台对副本恢复成功与恢复受阻的展示仍待页面验收。整套可信记录丢失按文档恢复流程处理。 |
| 断线和服务故障恢复后，已接纳的上报等到持久回执再出队，同一上报重放只有一份业务结果。 | **所验故障路径通过。** 两种架构的 SQLite 和 PostgreSQL 各有提交前、提交后两种实际 JVM 中断。分别核对关停前、服务重启后和 Agent 重放后的数据库记录。首次补传与重复重放后，业务记录和去重记录均为 1。队列积压、淘汰和拒绝计数现由诊断包与 Agent 日志提供。 [队列诊断](../../agent/internal/comm/evidence.go#L47) | BKL-034。真实磁盘满和长时间积压时，按产生、接纳、丢弃、重放与持久化数量完成对账。平台规模和长稳仍遵循第 26 项范围。 |

升级原生产物各 7/7。 [Linux amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381961653) · [Linux arm64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381429073) · [Windows 2022](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16380946386) · [Windows 2025](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16379479762)

配置恢复原生产物各 13/13。 [Linux amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16383680153) · [Linux arm64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16382576594) · [Windows 2022](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16379929387) · [Windows 2025](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16380524590)

补传产物各 2 种故障断点及重放，已核对汇总计数。升级契约校验在 SQLite 与 PostgreSQL 各 1/1。 [SQLite amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16382640250) · [SQLite arm64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16382865135) · [PostgreSQL 产物](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16379309762) · [SQLite 测试日志](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503797) · [PostgreSQL 测试日志](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503757)

## 集中取证、报表与恢复切换

2026-12-10 第五轮以 `main` 的 `9b99d35` 为基线，与 `662ec12` 仅有 Markdown 差异。按第 19～23 项核对取证和报表交付、恢复后的业务与身份，以及应用副本切换后的状态。 [报表设计](../73-报表增强与历史快照.md) · [取证与备份设计](../74-集中取证与自动恢复点.md) · [新机恢复指南](../105-离线冷恢复与新机灾备恢复指南.md) · [集群设计](../../deploy/cluster/README.md)

| 用户场景与设计要求 | 实际表现与判定 | 余项及验收条件 |
| --- | --- | --- |
| 管理员向最近在线的主机发起取证，能核对持久化结果和下载文件。 | **采集和下载通过，主机选择部分达到。** SQLite 与 PostgreSQL 各通过 12 项集成测试。四个原生环境各 7/7，覆盖进程重启后的原文件补传、持久回执和导出后保留隔离状态。生产页面 8/8，覆盖状态回显、下载校验、权限和窄屏操作。页面打开后，已有选项可在心跳过期后继续选择，提交才被 API 拒绝。 | REV-024 跟踪页面与提交条件；用同一目标验证心跳到期和恢复。BKL-052 保留固定诊断包及已有隔离样本之外的取证范围决定。 [缺陷证据](issues/REV-024.md) |
| 按日期、主机组与系统生成报表，导出可核对的文件，之后可从历史找回同一快照。 | **所验场景达到。** SQLite 与 PostgreSQL 各通过 21 项报表集成测试。浏览器 9/9，覆盖统计分母及未知项、条件变化后清空旧预览、快照保存、四种下载格式与摘要校验、定时配置及失败可见、权限和窄屏。生产页面输出的 PDF 通过内容检查，双库文档读取器检查通过。 | 统计及报表验证使用受控数据。现场存量、长周期留存与超大查询继续按 BKL-038／047 的已登记范围验收。 |
| 选取时间并恢复同一检查点的数据库及部署材料，源部署不可启动或丢失时能恢复业务与 Agent 身份。 | **完整检查点与受控新机恢复通过。** 两架构双库各 7/7 自动快照和恢复检查，恢复后原会话和核心主机可用。离线冷恢复、新部署、重发服务端证书后原 Agent mTLS 和旧 JWT 有效、意外中断后续跑，两架构双库各 4/4。工具恢复到指定时间之前最近的完整检查点，期间事务缺少连续回放。 | BKL-039 仍待跨主机异地恢复和实际业务数据下的 RPO／RTO。BKL-040 需确认允许的数据丢失量和停机时间，以及是否要求 PostgreSQL 连续 WAL 恢复。 |
| 应用节点故障后 Agent 重连，已接纳的指令及报告可以继续处理，控制台能解释失败状态。 | **同宿主双副本所验故障通过。** 两架构各 12 项原生场景和 15 项集群集成测试通过。覆盖 HAProxy 切换后 Agent 重连、待处理指令恢复、Redis／RabbitMQ 重启后恢复持久命令。集群页面 8/8，覆盖依赖故障、刷新失败时标记旧数据、队列失败详情及重试结果。 | BKL-041 待验跨宿主、数据库／Redis／RabbitMQ 的高可用接入、共享卷和入口故障切换，并核对业务数据。 |

CI 的报表和取证集成测试明确区分 SQLite 与 PostgreSQL。原生取证验证覆盖 Linux amd64／arm64、Windows Server 2022／2025。 [双库日志](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503989) · [报表产物](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381005709) · [取证页面](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16380134049) · [Linux amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381886235) · [Linux arm64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16382461276) · [Windows Server 2022](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16379504247) · [Windows Server 2025](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16379274554)

从归档逐项核对恢复与集群判定。本机串行通过备份调度 8 项、离线灾备单测 6 项与文档默认值检查 20 项。主机选项缺口用页面实际判断与内存 SQLite 谓词复现，浏览器断线场景待验。 [恢复 amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16382121216) · [恢复 arm64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381927556) · [集群 amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16380932919) · [集群 arm64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16382200130)

## 来源治理与原始日志

2026-12-10 第六轮以 `main` 的 `a5d647f` 为基线，与 `662ec12` 仅有 Markdown 差异。验收覆盖第 15～18 项和第 24 项。 [基线上游](../69-基线模板上游自动更新.md) · [厂商公告](../70-厂商漏洞公告原生接入.md) · [OpenCTI](../71-OpenCTI原生指标接入.md) · [来源治理](../72-多来源可信度与冲突处理.md) · [原始日志](../75-原始日志集中检索.md)

| 用户场景与设计要求 | 实际表现与判定 | 余项及验收条件 |
| --- | --- | --- |
| 跟踪签名候选及其原件，撤回或更换信任配置后准确判断是否还能审核、测试或发布。 | **服务端门槛通过，来源页部分达到。** 双库各通过 8 项集成测试，原生 OpenSCAP 用例在专用 SQLite 作业通过，该作业共 9/9。浏览器 8/8 覆盖候选链接、签名原件下载和撤回提示。公钥轮换后，候选审核按当前信任配置阻断，来源页继续将未过期的旧版本标为「有效」。 | REV-025 跟踪来源页与审核页的一致性。实际发布站点、目标 Profile 及主机规则效果继续按 BKL-023／046 验收。 [缺陷证据](issues/REV-025.md) |
| 查看厂商公告的来历、原件和适用性依据，避免把只有元数据的公告误判为主机受影响。 | **所验来源范围达到。** 专项 CI 四种官方原生样本全部通过，双库各 12/12。生产页面覆盖传输来源、原件摘要、已清理原件和只读操作。Red Hat 仅在完整二进制身份及配置产品映射下生成精确 EVR 声明，Ubuntu／Debian／Microsoft 的不足以判定适用性的记录保留为元数据。 | 厂商签名、二进制适用性映射和实际启用范围继续按 BKL-019／046 验收。 |
| 同步 OpenCTI 指标，能区分失败、有效空集及已知过期撤出，并看到 Agent 交付状态。 | **所验服务与页面场景达到。** 双库各 16/16，涵盖完整分页、失败保留旧库、成功空集撤销、到期撤出及发布回滚。固定官方 SDL 的生产查询契约和生产浏览器 7/7，覆盖本来源筛选、待撤出与待下发。 | BKL-020／046 待验真实实例账号可见范围、同步期间并发修改，以及离线主机连接后的逐台版本收敛。 |
| 管理员能解释同一 CVE 的来源冲突，复核后发布，并追溯暂停、隔离与恢复。 | **所验冲突和审计场景达到。** 双库各 26/26，覆盖同级适用性冲突暂停、撤销保留、旧复核失效、事务回滚及持久重试。生产页面 8/8，覆盖原始声明、复核上下文、审计和角色限制。 | BKL-020 保留实际 Agent 对账。以一次隔离或撤销为起点，按主机记录接收时间、有效版本及迟到重试结果。 |
| Agent 恢复在线后能查回原始日志，按时间、来源和字面关键词定位并核对原文及导出。 | **所验采集、入库和检索场景达到。** Linux 双架构各 5/5，Windows Server 2022／2025 各 6/6。双库各 12/12，生产浏览器 10/10，覆盖游标、原文空白、截断标记、摘要、CSV／NDJSON 和管理员权限。预先写入 Agent 队列的日志批次在服务提交前后中断，经重放、回执和重复重放，业务记录均收敛到一份。 | BKL-028／034 跟踪从真实源在断线期间产生日志、轮转或遇到容量拒绝，到恢复后检索的全程数量核对。验收按 Linux 两种固定文件与 Windows Security 4624／4625 的采集契约，记录队列淘汰及超出留存时限的条数。 |

来源证据含原生发布、数据库及生产浏览器。本机串行通过发布工具 2 项和文档默认值 20 项。轮换后的页面状态用两个组件的实际表达式核证。 [基线上游作业](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503594) · [基线上游产物](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16379079399) · [厂商公告](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381165511) · [OpenCTI](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16380299568) · [来源信任](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16379718321)

原始日志产物包含原生采集、数据库检索与浏览器。预置批次重放用双库原生进程产物核对，详细断点记录见本文件的 Agent 断线补传部分。 [Linux amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381120306) · [Linux arm64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16380829377) · [Windows Server 2022](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381411166) · [Windows Server 2025](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381066582) · [双库与页面](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16380158994)

## 文件事件、可选引擎与特征库增量

2026-12-10 第七轮以 `main` 的 `ee20df5` 为基线，与 `662ec12` 仅有 Markdown 差异。验收覆盖第 9～12 项。 [文件事件设计](../63-事件驱动实时监控与覆盖状态.md) · [ClamAV](../64-ClamAV引擎与扫描证据.md) · [原生 YARA](../65-原生YARA引擎与规则证据.md) · [特征库增量](../66-病毒特征库增量更新.md)

| 用户场景与设计要求 | 实际表现与判定 | 余项及验收条件 |
| --- | --- | --- |
| 启用文件事件监控后，能看出本机正在监听、正在补查还是覆盖降级。 | **常规及受控故障场景达到。** Linux amd64／arm64、Windows Server 2022／2025 原生场景各 16/16，包括写入、目录重建、范围变更及无害样本检出回报。双库各 3/3。两架构生产页面各 6/6，显示补查、监听停滞、离线及降级计数。 | BKL-008。按现场目录与文件系统记录未覆盖范围，核对大量文件变化或队列溢出后的覆盖恢复。补查完成只表示有界遍历结束。 |
| 配置 ClamAV 后能看到每台主机的就绪情况、错误和扫描实际版本。 | **配置后的所验流程达到。** 原生 CI 使用私有 clamd 和无害特征，覆盖扫描、压缩文件限制、隔离恢复及文件事件。双库各 2/2，两架构页面各 8/8，覆盖旧状态、主机选择、提交复查及多主机不同版本证据。 | BKL-013／014／046。现场 TLS 前置、完整特征库更新及业务文件覆盖仍待验。页面记录的 ClamAV 版本来自守护进程，完整定义的内容一致性需另行固定和确认。 |
| 使用原生 YARA 构建和审核过的规则，能看到就绪、不可用、过期及实际规则摘要。 | **所验构建与任务链路达到。** Linux 双架构和 Windows amd64 专项作业通过实际原生 Agent 检查。双库各 2/2。两架构页面各 9/9，覆盖旧 Agent、过期、规则摘要和逐主机任务证据。默认构建会显示不支持原生 YARA。 | BKL-013／014／015。目标部署的原生 Agent 物料、审核规则集兼容性、读取预算和性能仍待照实际配置验收。 |
| 发布内置特征库后，基库相符时增量切换，失败时回退，并可确认各主机应用版本。 | **更新机制达到所验范围，逐主机回显缺失。** 双库各 4/4。四个原生环境各 9 项重建和 8 项 Agent 检查通过，包括差量失败回退、重启与回执。安全库页面两架构各 6/6，展示发布版本和包大小。主机接口保留离线及恢复连接后上报的库版本，主机列表和详情均未显示。 [主机详情实测](#主机详情的版本与资源状态) | BKL-020。核对发布版本、逐主机上报版本及时间、增量或全量回退与失败的终态，并测量离线主机上线后的收敛时间。 |

本机运行实际 `fetchHosts`，输入两个上报不同库版本的模拟 REST 记录，输出均缺少特征库版本。主机详情 API 仍提供原值。另有 20 项文档默认值检查和 2 项前端覆盖状态测试通过。 [主机查询](../../server/alinksec-service/src/main/java/com/alinksec/service/query/HostQueryService.java#L52) · [前端适配](../../web/src/api/index.js#L458) · [安全库页](../../web/src/views/Libraries.vue#L13)

双库检查来自精确提交 `662ec12` 的日志。生产页面使用数据库捕获响应，覆盖状态和操作。 [SQLite 日志](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503797) · [PostgreSQL 日志](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503757) · [浏览器 amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16383745164) · [浏览器 arm64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381009822)

原生产物按平台保存。 [文件事件 Linux amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381206454) · [ClamAV Linux arm64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16382390628) · [YARA Linux amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16380955064) · [YARA Linux arm64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16379883352) · [YARA Windows amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381435119) · [增量 Linux amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381596668) · [增量 Windows Server 2025](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16379679053)

## 合规规则包与 SCAP 原生核查

2026-12-10 第八轮以 `main` 的 `71388d1` 为基线，与 `662ec12` 仅有 Markdown 差异。验收覆盖第 13～14 项。 [主机合规规则包](../67-等保2.0主机合规规则包.md) · [XCCDF／OVAL 设计](../68-XCCDF与OVAL原生解释.md)

| 用户场景与设计要求 | 实际表现与判定 | 余项及验收条件 |
| --- | --- | --- |
| 为适用主机审核、测试和发布二级或三级包，查看自动证据及需现场取证的条款。 | **规则包与审核门槛达到所验范围，原生执行覆盖仍待补证。** 四份包的本地重建检查通过。原生归档中，两种 Linux 架构各返回 56 项，分别为 18 项通过、15 项未通过、23 项执行异常。Windows Server 2022／2025 各返回 17 项，分别为 9 项通过、6 项未通过、2 项执行异常。Linux 异常包括日志路径缺失或无法取得元数据，以及 PAM 模块和 rsyslog 配置超出支持范围。双库 API 检查覆盖适用性、完整结果和异常阻断发布。 | BKL-021／022。在拟交付主机运行完整包，逐项对账执行异常、实际不合格和人工证据，再核对测试发布门槛。Linux 完整包的设计范围为 Ubuntu 24.04。 |
| 管理员根据自动证据追加人工复核，历史任务可追溯且证据可导出。 | **所验流程达到。** 双库 API 测试覆盖复核修订冲突、重新取证和撤回后的历史读取。生产页面两架构各 7/7，覆盖自动通过仍待人工复核、异常阻断通过或不适用、按角色查看，以及导出原任务摘要、自动证据与复核历史。 | BKL-021。使用现场业务材料完成相应条款的人工确认，按导出的证据索引核对受控原件。 |
| 对已审核 Profile 选择适用且就绪的主机，执行原生核查，按标准结果和得分查阅证据。 | **原生流程达到所验范围，目标选择部分达到。** Linux 双架构与 Windows amd64 的实际 Agent 各 7/7，验证原生 OVAL、Profile、CPE 和重启回执，三环境各核对五条原生规则结果。双架构浏览器各 6/6，协议夹具覆盖九种标准结果、加权得分、历史快照及下载摘要。页面测试和正式核查的目标列表只检查系统类型和引擎就绪，版本不符的主机仍可选，提交后才由服务端拒绝。 | REV-026 跟踪页面适用性。BKL-023 保留现场 Profile、目标系统、探针及性能验收。 [缺陷记录](issues/REV-026.md) |

本机通过四份规则包及编译目录的一致性检查、32 项打包工具测试、2 项命令与迁移一致性测试和 20 项文档默认值检查。两种架构的生产浏览器使用捕获的 SQLite 响应。真实 SQLite 和 PostgreSQL API 合同检查使用协议夹具，原生结果来自独立归档。 [双库 API 作业](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503721) · [浏览器 amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16383745164) · [浏览器 arm64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381009822)

等保原生产物保留逐项观测，SCAP 原生产物保留独立执行、结果摘要及实际 Agent 回报。 [等保 Linux amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16379868233) · [等保 Linux arm64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16380318044) · [等保 Windows Server 2022](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16379548799) · [等保 Windows Server 2025](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16380905289) · [SCAP Linux amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16380970791) · [SCAP Linux arm64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16380199997) · [SCAP Windows amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381230586)

## 本地口令检测与 Windows 登录防护

2026-12-10 第九轮以 `main` 的 `9bec21e` 为基线，与 `662ec12` 仅有 Markdown 差异。验收覆盖第 5～6 项。 [Linux 本地口令检测](../59-Linux弱口令字典检测与覆盖证据.md) · [Windows 登录防护](../60-Windows登录防护与覆盖状态.md)

| 用户场景与设计要求 | 实际表现与判定 | 余项及验收条件 |
| --- | --- | --- |
| 发起 Linux 本地口令检测，逐主机查看已核对、未覆盖、任务失败和晚到证据。 | **检测与结果契约通过所验场景，分页错误回显部分达到。** Linux 双架构各 5/5 原生合成数据对照。SQLite 和 PostgreSQL 各 11/11，覆盖混合目标、超时、晚到、去重与凭据字段不落库。两架构的浏览器各 5/5，覆盖字典有限性、历史发现、未支持、预算不足、晚到和刷新重试。翻页失败时，页码已经切换，表格仍显示上页覆盖，失败只出现在短时提示中。 | REV-027 核对分页失败与重试。BKL-012 保留候选更新、支持算法与交付范围决定。本模块覆盖支持范围内的 Linux 本地账户。 [缺陷记录](issues/REV-027.md) |
| 启用 Windows 登录防护后能区分规则已保存、主机正在监测、审核未开、采集异常与旧版不支持。 | **所验场景达到。** 双库各 4/4，覆盖规则独立启用、状态时效及回执与告警同事务。两架构的浏览器各 5/5，验证配置保存、读取失败重试、角色权限、旧版与离线以及窄屏。 | BKL-010／011。按实际 Windows 主机核对 Security 来源、审计和权限。支持场景限有有效远程来源的类型 3／10，域控及其他身份系统范围待确认。 |
| 在适用场景核对告警、限时封禁与恢复，能从证据区分已处理和待确认。 | **两版 Windows 原生环境的所验场景通过。** Windows Server 2022／2025 各 7/7，含真实 Security 事件、过滤器生命周期和进程退出清理。两版同机网卡 TCP 探测均记录拦截与恢复成功。双库验证告警持久化后回执及去重。 | BKL-011／034／044。真实远程 RDP／SMB 仅在现场按启用范围验收，核对事件、封禁及恢复。长时断线时继续核对接纳、回报与缺失。 |

本机通过 20 项文档默认值检查与 2 项前端覆盖状态测试。使用实际组件加载函数和模拟响应复现翻页失败后保留旧行。生产浏览器已覆盖同页刷新重试，翻页失败场景待验。 [SQLite 日志](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503797) · [PostgreSQL 日志](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503757) · [浏览器 amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16383745164) · [浏览器 arm64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381009822)

原生结果按平台核对。 [口令检测 Linux amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16382480332) · [口令检测 Linux arm64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16380219309) · [登录防护 Windows Server 2022](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16380729182) · [登录防护 Windows Server 2025](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381051734)

## Agent 资源自适应

2026-12-10 第十轮以 `main` 的 `073667b` 为基线，与 `662ec12` 仅有 Markdown 差异。核对第 4 项的资源退避、暂停与恢复，以及控制台状态。 [资源设计](../58-Agent资源自适应与有界补传.md) · [历史恢复证据](../94-原生资源恢复与失败证据.md)

| 用户场景与设计要求 | 实际表现与判定 | 余项及验收条件 |
| --- | --- | --- |
| Agent 遇到 CPU 或内存压力时，延后周期采集、限制主动扫描，压力降低后恢复。 | **所验反馈场景达到。** Linux 双架构各一次，Windows Server 2022／2025 各三个独立测试进程，每次 9/9。原生计数证据覆盖真实 CPU／RSS 压力、重新计算恢复窗口、共享读取限速、取消及采样失败。默认窗口由确定性测试覆盖。 | BKL-045。短窗原生样本使用测试进程，仍需在生产配置下测平均 CPU、常驻及扫描峰值 RSS、采集时延和业务影响。 |
| 批量任务繁忙或暂停时继续心跳和本地保护，待回报安全事件可重放。 | **所验路径达到。** Agent 回归确认压力事件入队、心跳独立、暂停仍有效、采集与扫描争用一个槽。离线重放的业务提交与重复去重见第四轮。 | BKL-028／029／034。按真实压力、磁盘余量和长期积压核对队列接纳、丢弃及恢复后的数量。 |
| 运维人员能解释当前采集为何延后，并区分资源退避、人工暂停和采样失败。 | **现有可见性为历史事件和指标。** Agent 上报变更原因、倍率和采样状态，并按可用性上报 CPU／RSS 指标。Chromium 验证主机详情只查询整机 CPU 和内存。 [状态上报](../../agent/internal/comm/resources.go#L39) · [主机详情实测](#主机详情的版本与资源状态) | BKL-045。以压力、采样失败、手动暂停、恢复和无新数据场景核对当前状态、时间及原因。 |

本机 20 项文档检查和 13 项发布门禁、平台及模拟附件测试通过。精确主线的八份资源原生记录均核对了源码 SHA 和 CI 编号。 [Linux amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16379549585) · [Linux arm64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16379789285) · [Windows Server 2022](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16379354302) · [Windows Server 2025](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16380368407)

## 主机详情的版本与资源状态

2026-12-11 从 `main` 的 `e73ce09` 复核，非 Markdown 文件与 CI 的 `662ec12` 一致。用 Agent 仓库的心跳、病毒库版本更新和离线状态方法驱动样例主机，以 MockMvc 捕获主机列表和详情的实际响应。SQLite 与 PostgreSQL 16 各通过 1 项观察用例，均保留主机心跳及版本。Chromium 使用 CI 前端构建重放 SQLite 响应。 [心跳写入](../../server/alinksec-service/src/main/java/com/alinksec/service/heartbeat/HeartbeatService.java#L66) · [主机查询](../../server/alinksec-service/src/main/java/com/alinksec/service/query/HostQueryService.java#L52) · [CI 前端构建](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16379708448)

| 阶段 | 主机接口 | 主机管理页面 |
| --- | --- | --- |
| 离线 | 列表与详情都保留上次上报的库版本，详情带上次策略版本及心跳 | 显示离线，列表和详情均无特征库版本，详情显示固定的策略 `v20260820` |
| 恢复连接，库版本仍旧 | 详情中的策略版本已更新，两个接口均保留旧库版本 | 显示在线，详情依旧显示固定策略值，列表和详情均未显示旧库版本 |
| 最新库版本已上报 | 列表与详情均返回新的库版本 | 列表和详情仍无库版本，无法从页面确认是否完成更新 |

指标拦截器用 Linux amd64 原生记录的 CPU 退避倍率 2、采样失败时倍率 8、恢复正常时倍率 1 构造可用的资源指标响应。浏览器在三个场景打开详情均只请求整机 CPU 和内存两个区间查询，没有读取退避倍率和采样状态。人工暂停独立保存在 Agent 内部，主机页也没有此状态。实际离线主机的版本收敛时间、人工暂停及恢复的界面表现仍待验。 [Linux amd64 原生记录](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16379549585) · [指标查询](../../web/src/api/index.js#L322) · [Agent 暂停状态](../../agent/internal/comm/comm.go#L1031)

BKL-010 跟踪主机详情显示准确的 Agent 策略版本，BKL-020 跟踪逐主机特征库版本、更新时间与更新结果。BKL-045 保留退避、采样和暂停三类资源状态的回显验收。 [策略详情字段](../../web/src/views/Hosts.vue#L73) · [未解决事项](OPEN-ISSUES.md)

## 29 项验收总表

第 1～24 项均有设计核对记录。表中「已验」指对应的测试环境和用例。修复、待复核和现场验收继续沿用各自状态。 [模块计划](../19-模块完善计划.md#用户确认的后续顺序) · [缺陷与台账](OPEN-ISSUES.md) · [字段及现场编号](../85-设计目标覆盖与补齐总台账.md#原-29-项模块逐项映射)

| 项 | 所验结果 | 剩余验收条件 |
| --- | --- | --- |
| 1 Agent 升级 | 四环境启动失败回退与续报通过。 | 缺逐主机批次结果，候选防护兼容性和掉电恢复待验。BKL-026／032。 |
| 2 主机隔离 | 原生租约、失联撤销与页面状态通过。 | 现场 IPv6、整机断电及历史 arm64 间歇异常。BKL-044。 |
| 3 配置恢复 | 四环境可信配置恢复和离线留存通过。 | 页面区分恢复成功或受阻，凭据全损按单独恢复流程。 |
| 4 资源自适应 | CPU／RSS 退避、恢复和共享读取预算通过。 | 主机页缺当前退避状态，现场常驻和峰值指标待验。BKL-045。 |
| 5 本地口令检测 | Linux 双架构、双库结果和覆盖状态通过。 | 修复失败翻页的旧数据。候选更新及外部身份范围待定。REV-027、BKL-012。 |
| 6 Windows 登录 | 两版 Windows 所验采集、处置和恢复通过。 | 真实 RDP／SMB 和其他登录范围。BKL-010／011／044。 |
| 7 Windows 勒索归因 | 两版 Windows 原生 ETW 写入者归因通过。 | 业务负载、实际兼容性及响应时间待验。BKL-043／044／055。 |
| 8 Windows 补丁 | 双库状态和两版原生 WUA 受控流程通过。 | 指定补丁的实际安装、重启、复核与回退。BKL-024。 |
| 9 文件事件 | 四环境文件变化、降级和恢复通过。 | 实际目录、文件系统及高负载时的覆盖。BKL-008。 |
| 10 ClamAV | 私有引擎、无害扫描、任务版本与页面通过。 | 现场 TLS 服务、正式特征库及业务样本。BKL-013／014／046。 |
| 11 原生 YARA | 三平台构建、规则摘要及任务证据通过。 | 实际可选物料、目标规则集和资源预算。BKL-013～015。 |
| 12 特征库增量 | 双库发布与四环境差量、全量回退通过。 | 逐主机版本、回退结果和离线收敛。BKL-020。 |
| 13 合规规则包 | 四份包、双库复核和导出通过。 | 原生仍有执行异常，现场人工证据和适用系统待验。BKL-021／022。 |
| 14 XCCDF／OVAL | 三平台 SCAP 原生结果与回执通过。 | REV-026 已复核关闭。BKL-023 待补验现场 Profile。 |
| 15 基线上游 | 签名、撤回和轮换后服务端门槛通过。 | 来源页旧索引可用性回显及实际签名站点。REV-025、BKL-046。 |
| 16 厂商公告 | 四种官方格式、双库和证据页面通过。 | 厂商签名与二进制适用性范围。BKL-019／046。 |
| 17 OpenCTI | 受控分页、空集撤销和过期撤出通过。 | 实际实例、账号范围与同步变更。BKL-020／046。 |
| 18 来源信任 | 双库冲突、审计、隔离与重新采用通过。 | 实际 Agent 逐台接收和版本收敛。BKL-020。 |
| 19 报表 | 导出、历史快照、定时和权限通过所验场景。 | 长周期留存、扩展查询和现场容量。BKL-038／047。 |
| 20 取证 | 原生回传、下载摘要及管理员角色限制通过。 | 过期主机选择及扩展取证范围。REV-024、BKL-052。 |
| 21 自动备份与恢复 | 双库检查点、冷恢复和预置新机恢复通过。 | 跨主机异地实操与可接受丢失量，连续 WAL 恢复范围待定。BKL-039／040。 |
| 22 多副本 HA | 同宿主副本切换、Agent 重连和指令恢复通过。 | 跨宿主、入口和共享卷切换。BKL-041。 |
| 23 Redis／RabbitMQ | 所验依赖重启后恢复持久指令。 | 实际依赖 HA 及故障恢复时序。BKL-041／042。 |
| 24 原始日志 | 四环境采集、双库检索与受控重放通过。 | 现场轮转、队列淘汰和恢复后日志对账。BKL-028／034。 |
| 25 系统适配 | 已有 CI 平台证据。 | 用户延期，保持 F25-OS／F25-STABILITY。 |
| 26 规模与长稳 | 已有固定短时负载证据。 | 用户延期，保持 F26-SOAK／F26-METRICS。 |
| 27 真实外部服务 | 已有公共来源与受控服务证据。 | 用户延期，保持 F27-SOURCES／F27-PATCH。 |
| 28 历史库升级 | 当前全新部署。 | 不适用，出现存量需求再建立专项。 |
| 29 正式发版与交接 | v0.0.4 已发布，发布记录、标签、六个附件入口和清单的精确 CI 一致。 | 后续版本及生产部署仍依各自指令与证据。BKL-054。 |

v0.0.4 的标签提交为 `b40dc90`。本轮核对公开 Release 的六个附件条目、清单自身 SHA256、四个载荷的已记录摘要及三个双架构镜像条目。清单引用的 CI 为 27/27，发布工作流四项作业成功，当时的发布作业核验了镜像索引。当前环境无法连接镜像仓库复验，四个大附件也未重新下载验字节。 [版本 Release](https://github.com/wybroot/alinksec/releases/tag/v0.0.4) · [版本 CI](https://github.com/wybroot/alinksec/actions/runs/40200222456) · [发布工作流](https://github.com/wybroot/alinksec/actions/runs/40201732291)

优先处理会影响实际处置或使结果难以确认的问题。先核对人工处置的终态和对账（BKL-026），以及扫描与修复结果的到达顺序（REV-020、REV-023）。在对应功能回归中处理逐主机结果与前端缺陷，再按已确认范围补现场证据。 [未解决事项和验收条件](OPEN-ISSUES.md) · [现场交付清单](../80-发版准备与现场交付.md#现场待验收记录)

## 后续功能验收入口

| 使用场景 | 计划与设计入口 | 优先核对的实际结果 |
| --- | --- | --- |
| 发现风险、执行处置、确认主机结果 | 实时防护、指令与回执，模块 2、5～12 | 策略配置后实际覆盖哪些主机，命中后按规则执行什么，断线或失败后怎么回报与撤销。 [扩展能力设计](../05-扩展能力设计.md) · [命令链路矩阵](backlog/BKL-026.md) |
| 部署与维护 Agent，断网期间持续保护 | 模块 1、3、4、24 | 真实服务升级失败后回退，配置恢复，断线补传与预算边界，恢复后控制台事实一致。 [模块计划](../19-模块完善计划.md) |
| 核对基线、漏洞与来源，再执行修复 | 模块 8、13～18 | 目标适用性、来源可信度、审批、实际执行，以及复测后状态是否有证据。 [修复闭环设计](../51-漏洞覆盖历史与审批派发闭环.md) |
| 取证、报表、恢复与服务切换 | 模块 19～23 | 同一条证据的查询和导出，备份恢复后的身份与业务可用性，单节点故障后的指令和回执。 [部署与验证索引](../README.md#部署与验证) |
| 审查安全库来源、候选变更和原始日志 | 模块 15～18、24 | 核对来源冲突、候选发布与撤回能否追溯，以及断线和恢复后能否查回原始日志。 [模块计划](../19-模块完善计划.md) |
| 确认事件采集和可选引擎覆盖 | 模块 9～12 | 核对原生事件采集、ClamAV／YARA 部署与失败提示，以及增量下发后逐主机版本是否可查。 [模块计划](../19-模块完善计划.md) |
| 从合规内容中选定规则并核对执行结果 | 模块 13～14 | 核对规则包适用系统、SCAP Profile 选择、真实执行结果和人工复核证据。 [合规规则包](../67-等保2.0主机合规规则包.md) · [原生解释](../68-XCCDF与OVAL原生解释.md) |
| 确认主机口令检测和登录防护的适用范围 | 模块 5～6 | 核对启用状态、采集故障提示、证据回报和适用系统，确认哪些主机和登录类型已纳入。 [模块计划](../19-模块完善计划.md) |
| 现场交付 | 模块 25～29 | 25～27 现场延期，28 在全新部署范围不适用，29 按发布及交接要求单独核对。 [交付清单](../80-发版准备与现场交付.md) |
