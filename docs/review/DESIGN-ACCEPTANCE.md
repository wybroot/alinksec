# 功能设计验收

2026-12-10 首轮。以 `main` 的 `cf0d0ce` 为审查基线，非 Markdown 文件与 CI 提交 `662ec12f1c947b4159489681ffa5ed1ac97649e0` 一致。原 29 项开发范围见模块计划，模块与待办的对应关系沿用总台账。 [模块计划](../19-模块完善计划.md) · [29 项映射](../85-设计目标覆盖与补齐总台账.md#原-29-项模块逐项映射) · [基线 CI](https://github.com/wybroot/alinksec/actions/runs/48501457626)

## 关键审计与告警通知

本轮从管理员查看审计和告警通道的使用场景出发，核对入口、持久化、外部投递与结果回显。审计要求来自总体架构及 BKL-035，通知要求来自 BKL-037，真实机器人收信纳入第 27 项。 [总体架构](../01-总体架构与技术选型.md) · [审计设计](../103-关键动作可靠审计与命令操作者关联.md) · [通知设计](../110-Webhook业务回执校验、限流退避与失败可见性规范.md)

| 用户场景与要求 | 实际表现与判定 | 余项及验收条件 |
| --- | --- | --- |
| 管理员执行单主机处置，应能从审计查到操作者、目标和关联指令，并区分 HTTP 成功与业务拒绝。 | **覆盖所验场景。** SQLite 与 PostgreSQL 集成测试核对同一指令的 `issued_by`、审计 `command_id` 及目标，并断言 HTTP 200 的业务拒绝落为失败记录。前端检查通过业务结果与审计写失败提示。 [后端断言](../../server/alinksec-bootstrap/src/test/java/com/alinksec/bootstrap/AuditReliabilityIntegrationTest.java#L289) · [前端检查](../../web/test/audit-log.test.js) | 真实浏览器的筛选与查询交互待验。 |
| 修改一条防护规则，应能从审计追到该次变更触发的策略同步指令。 | **部分达到。** `policy_sync` 指令保留操作人。修改规则的审计使用静态元数据，未关联批次或命令 ID。在线主机的同步指令分别生成，审计页无法把它们归到同一次修改。 [规则入口](../../server/alinksec-gateway/src/main/java/com/alinksec/gateway/rest/ProtectController.java#L99) · [在线下发](../../server/alinksec-service/src/main/java/com/alinksec/service/protect/PolicyStoreService.java#L221) | BKL-035。用两台在线主机验证一次规则变更可从审计定位对应策略版本和全部目标指令。按任一指令也可查回同一次变更，两次连续修改应能区分。 |
| 关键操作被审计拒绝时，规则、命令及外部动作的实际结果应与拒绝一致。 | **部分达到。** 双库测试验证规则回滚且发送器未被调用。通知测试发送会先请求接收方再写关键审计，源码显示接收方可能已接受投递而接口随后报错。 [双库断言](../../server/alinksec-bootstrap/src/test/java/com/alinksec/bootstrap/AuditReliabilityIntegrationTest.java#L382) · [通知审计缺口](issues/REV-016.md#2026-12-10-审查结论) | REV-016。用记录型发送器核对审计失败时无投递，审计成功时可查询投递结果。实际集群的审计失败场景待验。 |
| 管理员能区分通知接受、业务拒绝、限流和重试耗尽，可查询失败原因并人工重试。 | **SQLite 所验场景通过。** 集成测试以本地 HTTP 接收端验证业务拒绝、429 退避、最终接受、耗尽查询和人工重试复用同一幂等键。页面已有状态、原因和重试入口，前端检查通过入口与参数。 [服务集成测试](../../server/alinksec-bootstrap/src/test/java/com/alinksec/bootstrap/WebhookReceiptIntegrationTest.java) · [页面](../../web/src/views/System.vue#L77) | BKL-037。当前 PostgreSQL 专项未执行同一通知测试类，且页面交互尚待浏览器实测。第 27 项真实机器人接收依原现场计划验收。 |

本地执行 `node --test --test-concurrency=1 web/test/audit-log.test.js web/test/notify-receipt.test.js`，6/6 通过。核对精确 CI 日志，审计集成测试 SQLite 与 PostgreSQL 各 4/4，SQLite 通知集成测试 2/2，回执解析单测 4/4。 [SQLite 日志](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503797) · [PostgreSQL 日志](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503757)

## 主机隔离与失联恢复

原模块第 2 项要求控制台能够确认隔离生效、失联后由本机看护撤销，并按实际恢复结果显示状态。`662ec12` 的 Linux amd64、Linux arm64、Windows Server 2022 和 2025 原生产物各 11/11，通过 10 秒租约、业务 IPv4 阻断、手动解除、失联和 Agent 停止后的恢复，以及结果补报。生产前端在双架构 CI 中使用捕获的数据库响应，验证解除待确认、失败与已自动解除的状态。 [隔离设计](../56-主机隔离租约与失联撤销.md) · [Linux amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381707143) · [Linux arm64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16380969755) · [Windows Server 2022](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381086354) · [Windows Server 2025](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381921429) · [页面用例](../../web/test/isolation-browser.mjs)

所验的隔离和恢复流程达到设计要求。真实 IPv6 外网流量、整机断电和目标系统适配继续按现场条件验收。Ubuntu 22.04 arm64 历史间歇异常保留在 BKL-044。 [原生异常与验收边界](../76-系统适配与规模验收.md#原生稳定性回归)

## 防护策略生效与人工处置

2026-12-10 第二轮以 `main` 的 `38c6185` 为基线。该提交与 `662ec12` 仅有 Markdown 差异。按原设计核对配置保存、本地防护、人工指令和控制台结果。 [总体设计 §5.4](../01-总体架构与技术选型.md#54-实时防护链路低延迟要求) · [指令状态](../02-通信协议设计.md#3-指令可靠性设计) · [逐主机覆盖契约](../102-逐主机防护策略应用与引擎覆盖状态.md)

| 用户场景与设计要求 | 实际表现与判定 | 余项及验收条件 |
| --- | --- | --- |
| 保存策略后能判断每台主机实际应用的版本和逐规则生效动作。 | **部分达到。** Agent 回报应用结果，双库服务测试覆盖失败、滞后、离线、过期和同一引擎混合动作。桌面能展开逐规则状态与动作，窄屏主机卡片只显示引擎汇总。 [双库断言](../../server/alinksec-bootstrap/src/test/java/com/alinksec/bootstrap/ProtectionCoverageIntegrationTest.java) · [页面缺口](issues/REV-017.md#2026-12-10-审查结论) | BKL-010、REV-017／018。用同一组规则核对桌面与窄屏的生效结果，以及登录日志采集受阻、恢复时的状态变化。 |
| 勒索规则在 Agent 本地按配置处理，结束进程需要可信的写入者证据和进程身份。 | **原生回归通过。** Linux 双架构 fanotify 与 Windows Server 2022／2025 ETW 的原生检查均通过，覆盖写入者归因与安全响应。 [设计 §2](../05-扩展能力设计.md#2-勒索诱饵防护) · [Linux amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503633) · [Linux arm64](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503782) · [Windows 2022](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503241) · [Windows 2025](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503651) | BKL-043／055。诱饵响应小于 3 秒的目标以及现场业务兼容性仍按各自范围验收。 |
| 操作员能人工结束目标进程，并看到这次指令的最终结果。 | **部分达到。** SQLite 集成测试覆盖主机进程实例绑定、旧 Agent 拒绝和指令状态。人工终止已有服务端和 Agent 入口。控制台未接入该动作，也无法从操作入口跟踪该次指令的终态。告警页提供的是标记和忽略。 [处置接口](../../server/alinksec-gateway/src/main/java/com/alinksec/gateway/rest/ProtectController.java#L118) · [指令测试](../../server/alinksec-bootstrap/src/test/java/com/alinksec/bootstrap/ProcessInstanceKillIntegrationTest.java) · [告警页](../../web/src/views/Alerts.vue#L65) | BKL-026。用受控进程核对前端目标选择、指令接收、执行成功、目标已变化导致拒绝和超时待确认，并验证不同结果能按同一指令查到。 |
| 操作员能手动封禁 IP 并查看处置结果。 | **未达到。** 总体设计列有人工 IP 封禁。当前登录防护的 IP 封禁由已生效的规则触发，手动处置接口和 Agent 指令分支尚未接通此功能。 [总体要求](../01-总体架构与技术选型.md#54-实时防护链路低延迟要求) · [服务端动作](../../server/alinksec-service/src/main/java/com/alinksec/service/protect/ProtectRuleService.java#L123) · [Agent 动作](../../agent/internal/comm/comm.go#L1076) | BKL-026。按设计补齐手动入口和结果回显后，核对权限、授权目标、执行与解除、失联和失败结果。人工处置端到端小于 1 秒按 BKL-043 核对。 |

本地运行防护配置、覆盖和指令面板前端测试，9/9 通过。`662ec12` 的 `ProtectionCoverageIntegrationTest` 在 SQLite 和 PostgreSQL 各 4/4 通过，SQLite 的 `ProcessInstanceKillIntegrationTest` 2/2 通过。人工处置入口的缺口来自源码核对。 [SQLite 与 Agent 日志](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503797) · [PostgreSQL 日志](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503757)

## 漏洞与基线修复

2026-12-10 第三轮以 `main` 的 `99ad630` 为基线，与 `662ec12` 仅有 Markdown 差异。验收从选定目标开始，核对适用性、审批、排队、执行和复测。 [软件包修复设计](../51-漏洞覆盖历史与审批派发闭环.md) · [扩展能力 §3](../05-扩展能力设计.md#3-漏洞一键修复) · [Windows 更新设计](../62-Windows更新发现与自动修复.md)

| 用户场景与设计要求 | 实际表现与判定 | 余项及验收条件 |
| --- | --- | --- |
| 在漏洞列表选择适用的软件包，交由指定账号审批并在维护窗口执行。 | **所验场景达到。** SQLite 与 PostgreSQL 各通过 25 项工作流测试，覆盖审批、并发去重、窗口、取消、复核撤回和包字节变化。生产页面回归确认旧 Agent、过期规则与冲突证据会阻断修复。 [工作流断言](../../server/alinksec-bootstrap/src/test/java/com/alinksec/bootstrap/VulnerabilityWorkflowIntegrationTest.java) · [页面场景](../../web/test/vulnerability-provenance-browser.mjs) | 目标系统的真实补丁、业务健康与回退演练按 BKL-024 验收。 |
| 安装后能区分已复核、失败或待重启，并在后续采集仍发现旧版本时保留原处置历史。 | **软件包结果处理达到所验范围。** 结果处理需要 Agent 确认安装后身份与完整版本。双库用例核对未复核结果、重复结果、再次发现受影响版本及历史关联。Windows 的双库各 8 项集成测试、双架构生产页面和两版原生 WUA 受控安装均通过，待重启与待复核有单独状态。 [结果处理](../../server/alinksec-service/src/main/java/com/alinksec/service/fix/FixResultService.java) · [Windows 2022](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503241) · [Windows 2025](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503651) | 指定 WSUS／Windows Update 补丁实际安装并重启后的复核保留现场验收，见 BKL-024 和第 27 项。 |
| 从基线不合格的项目发起配置修复，看到排队、Agent 执行、复核或回滚。 | **部分达到。** 服务器核对模板适用性和最近失败证据，记录与指令同事务入库。SQLite 的命令可靠性测试 8/8，Agent 临时文件用例通过到期拒绝和正常执行复核。页面收到 `taskId` 就提示「Agent 执行中」，而此时指令可能仍在等待派发。 [任务创建](../../server/alinksec-service/src/main/java/com/alinksec/service/fix/FixTaskService.java#L63) · [页面提示](../../web/src/views/Baseline.vue#L354) · [命令断言](../../server/alinksec-bootstrap/src/test/java/com/alinksec/bootstrap/CommandReliabilityIntegrationTest.java#L251) | BKL-026 跟踪状态回显。用离线主机验证提交后显示等待派发，收到实际执行状态后才进入执行中，并核对成功、失败、回滚和迟到结果。REV-023 的 PostgreSQL 与实际集群专项待验。 |

本地 `node --test --test-concurrency=1 web/test/vulns.test.js` 通过 5/5。精确 CI 的 SQLite 基线包测试 78/78，基线并发报告测试在 SQLite 和 PostgreSQL 各 1/1。生产浏览器的基线包审核与混合系统选模通过。基线配置修复提示的判定来自源码与现有离线用例，本轮未重跑该页面场景。 [SQLite、Agent 与页面日志](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503797) · [PostgreSQL 日志](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503757)

## Agent 升级、配置恢复与断线补传

2026-12-10 第四轮以 `main` 的 `49d75b0` 为基线，与 `662ec12` 仅有 Markdown 差异。核对原生服务恢复、控制台结果及业务上报持久回执。 [升级设计](../55-Agent升级看护与自动回退.md) · [配置恢复设计](../57-Agent配置防篡改与可信恢复.md) · [断线补传设计](../58-Agent资源自适应与有界补传.md)

| 用户场景与设计要求 | 实际表现与判定 | 余项及验收条件 |
| --- | --- | --- |
| 灰度升级后确认每台主机生效或回退，失败时能判断是否需要人工处理。 | **原生流程通过，控制台结果待补。** Linux amd64、Linux arm64、Windows Server 2022 和 2025 各 7/7，覆盖候选启动、失败回退、看护重启、结果补传和证书保留。升级页在指令入队后显示下发数量，结果区只有版本分布，无法从本次升级区分逐主机的等待派发、成功、失败已回退和回退异常。 [升级页面](../../web/src/views/System.vue#L5) · [下发结果](../../server/alinksec-service/src/main/java/com/alinksec/service/upgrade/UpgradeService.java#L153) | BKL-032 与 BKL-026。按升级批次核对主机与指令结果，用成功、回退和待人工处理的场景核对回显。候选的防护兼容性和整机断电恢复保留验收。 |
| 本地配置或策略副本异常时继续使用可信内容，重启后保留身份并补报恢复事件。 | **原生所验范围通过。** 四个原生环境各 13/13。结果覆盖在线副本恢复、异常副本下重启、离线留存与稳定事件重放，认证身份保持不变。 [配置恢复设计与事件](../57-Agent配置防篡改与可信恢复.md#事件与保留边界) | 控制台对副本恢复成功与恢复受阻的展示仍待页面验收。整套可信记录丢失按文档恢复流程处理。 |
| 断线和服务故障恢复后，已接纳的上报等到持久回执再出队，同一上报重放只有一份业务结果。 | **所验故障路径通过。** 两种架构的 SQLite 和 PostgreSQL 各有提交前、提交后两种实际 JVM 中断。分别核对关停前、服务重启后和 Agent 重放后的数据库记录。首次补传与重复重放后，业务记录和去重记录均为 1。队列积压、淘汰和拒绝计数现由诊断包与 Agent 日志提供。 [队列诊断](../../agent/internal/comm/evidence.go#L47) | BKL-034。真实磁盘满和长时间积压时，按产生、接纳、丢弃、重放与持久化数量完成对账。平台规模和长稳仍遵循第 26 项范围。 |

升级原生产物各 7/7。 [Linux amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381961653) · [Linux arm64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16381429073) · [Windows 2022](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16380946386) · [Windows 2025](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16379479762)

配置恢复原生产物各 13/13。 [Linux amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16383680153) · [Linux arm64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16382576594) · [Windows 2022](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16379929387) · [Windows 2025](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16380524590)

补传产物各 2 种故障断点及重放，已核对汇总计数。升级契约校验在 SQLite 与 PostgreSQL 各 1/1。升级页缺口来自源码核对。 [SQLite amd64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16382640250) · [SQLite arm64](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16382865135) · [PostgreSQL 产物](https://github.com/wybroot/alinksec/actions/runs/48501457626/artifacts/16379309762) · [SQLite 测试日志](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503797) · [PostgreSQL 测试日志](https://github.com/wybroot/alinksec/actions/runs/48501457626/job/148996503757)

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

## 后续功能验收入口

| 使用场景 | 计划与设计入口 | 优先核对的实际结果 |
| --- | --- | --- |
| 发现风险、执行处置、确认主机结果 | 实时防护、指令与回执，模块 2、5～12 | 策略配置后实际覆盖哪些主机，命中后按规则执行什么，断线或失败后怎么回报与撤销。 [扩展能力设计](../05-扩展能力设计.md) · [命令链路矩阵](backlog/BKL-026.md) |
| 部署与维护 Agent，断网期间持续保护 | 模块 1、3、4、24 | 真实服务升级失败后回退，配置恢复，断线补传与预算边界，恢复后控制台事实一致。 [模块计划](../19-模块完善计划.md) |
| 核对基线、漏洞与来源，再执行修复 | 模块 8、13～18 | 目标适用性、来源可信度、审批、实际执行，以及复测后状态是否有证据。 [修复闭环设计](../51-漏洞覆盖历史与审批派发闭环.md) |
| 取证、报表、恢复与服务切换 | 模块 19～23 | 同一条证据的查询和导出，备份恢复后的身份与业务可用性，单节点故障后的指令和回执。 [部署与验证索引](../README.md#部署与验证) |
| 审查安全库来源、候选变更和原始日志 | 模块 15～18、24 | 核对来源冲突、候选发布与撤回能否追溯，以及断线和恢复后能否查回原始日志。 [模块计划](../19-模块完善计划.md) |
| 现场交付 | 模块 25～29 | 25～27 现场延期，28 在全新部署范围不适用，29 按发布及交接要求单独核对。 [交付清单](../80-发版准备与现场交付.md) |
