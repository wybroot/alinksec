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

## 后续功能验收入口

| 使用场景 | 计划与设计入口 | 优先核对的实际结果 |
| --- | --- | --- |
| 发现风险、执行处置、确认主机结果 | 实时防护、指令与回执，模块 2、5～12 | 策略配置后实际覆盖哪些主机，命中后按规则执行什么，断线或失败后怎么回报与撤销。 [扩展能力设计](../05-扩展能力设计.md) · [命令链路矩阵](backlog/BKL-026.md) |
| 部署与维护 Agent，断网期间持续保护 | 模块 1、3、4、24 | 真实服务升级失败后回退，配置恢复，断线补传与预算边界，恢复后控制台事实一致。 [模块计划](../19-模块完善计划.md) |
| 核对基线、漏洞与来源，再执行修复 | 模块 8、13～18 | 目标适用性、来源可信度、审批、实际执行，以及复测后状态是否有证据。 [修复闭环设计](../51-漏洞覆盖历史与审批派发闭环.md) |
| 取证、报表、恢复与服务切换 | 模块 19～23 | 同一条证据的查询和导出，备份恢复后的身份与业务可用性，单节点故障后的指令和回执。 [部署与验证索引](../README.md#部署与验证) |
| 现场交付 | 模块 25～29 | 25～27 现场延期，28 在全新部署范围不适用，29 按发布及交接要求单独核对。 [交付清单](../80-发版准备与现场交付.md) |
