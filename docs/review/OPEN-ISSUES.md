# 未解决事项索引

更新日期为 2026-12-31。源码基线与证据范围见 [STATE.md](STATE.md)。详细事实、修复提交和验收证据见对应单项卡。

| ID | 优先级 | 状态 | 问题与实际影响 |
| --- | --- | --- | --- |
| [REV-015](issues/REV-015.md) | P1 | VERIFY | 已随 PR #80（`ebfa72f9`，`main` CI `50369980668` 27/27）补齐移动端覆盖卡片逐规则状态、有效动作与原因，待审阅复核关闭。 |
| [REV-016](issues/REV-016.md) | P1 | VERIFY | 已随 PR #78（`5766337a`，`main` CI `50351317034` 27/27）拆分为同事务意图+关键审计先行（审计失败零外发）及 `TEST-...` 投递追踪与回执核对，待审阅复核关闭。 |
| [REV-017](issues/REV-017.md) | P2 | VERIFY | 已随 PR #80（`ebfa72f9`，`main` CI `50369980668` 27/27）补齐移动端（`<=640px`/`390px`）逐规则状态、有效动作与异常说明，待审阅复核关闭。 |
| [REV-018](issues/REV-018.md) | P2 | VERIFY | 已随 PR #80（`ebfa72f9`，`main` CI `50369980668` 27/27）补齐日志交付受阻/停滞（`delivery_blocked`/30s 超时）及多源部分降级提示，待审阅复核关闭。 |
| [REV-020](issues/REV-020.md) | P1 | VERIFY | 已随 PR #79（`2b63d700`，`main` CI `50359173912` 27/27）补齐扫描先入库收敛、迟到 ACK 保留、旧账本兼容、中断升级收尾及开放流回执重试，待审阅复核关闭。 |
| [REV-022](issues/REV-022.md) | P1 | VERIFY | 已随 PR #82（`e6013e1f`，`main` CI `50386884645` 27/27）补齐主机详情手动终止进程入口、命令回执追踪及 Linux `pidfd_open` `ENOSYS` 失败闭合，待审阅复核关闭。 |
| [REV-023](issues/REV-023.md) | P1 | VERIFY | 已随 PR #79（`2b63d700`，`main` CI `50359173912` 27/27）补齐修复结果先入库收敛为 `ST_DONE` 及 `CommandReliabilityIntegrationTest` 正式加入 PostgreSQL CI，待审阅复核关闭。 |
| [REV-024](issues/REV-024.md) | P2 | VERIFY | 已随 PR #81（`7c881bcc`，`main` CI `50375808880` 27/27）补齐 120s 心跳实时时钟检查、原因标注、保留用途与失联后自动刷新提示，待审阅复核关闭。 |
| [REV-025](issues/REV-025.md) | P2 | VERIFY | 已随 PR #81（`7c881bcc`，`main` CI `50375808880` 27/27）在来源详情返回 `receipt_config` 并与候选审核页共享信任配置/暂停/撤回/过期判定，待审阅复核关闭。 |
| [REV-027](issues/REV-027.md) | P2 | VERIFY | 已随 PR #81（`7c881bcc`，`main` CI `50375808880` 27/27）改为受控分页、持久化可重试错误提示与过期旧结果详情一致禁用，待审阅复核关闭。 |
| [REV-028](issues/REV-028.md) | P2 | VERIFY | 旧向导每次打开发码，已有注册码无法在页面管理。PR #101 已合入临时单机安装、可复用命令、脱敏管理与审计，SQLite 与 PostgreSQL 注册及审计回归均通过，新证书链已通过本地严格校验，存量证书轮换、Windows、ARM64 及真实 systemd 安装仍待验。 |

REV-024～027 的历史浏览器复现证据见 [操作与结果](evidence/2026-12-10-page-scenarios.md)。

共 11 项未关闭，均为 `VERIFY`，0 项 `OPEN`，累计关闭 17 项。PR #78～#82 的首轮实现已合入 `main`。[REV-026 关闭证据](issues/REV-026.md#2026-12-30-关闭复核) · [REV-019 关闭证据](issues/REV-019.md#2026-12-10-关闭复核) · [REV-021 关闭证据](issues/REV-021.md#2026-12-10-关闭复核) · [缺陷总索引](../83-项目复查待修复缺陷.md)

## 既有待办，不重复编号

| ID | 原状态 | 后续关注 |
| --- | --- | --- |
| BKL-004 | IN_PROGRESS | 已随 PR #86（`686d63cd`，`main` CI `50477159872` 首轮 27/27）与 PR #92（`31a32095`，`main` CI `50526965089` 首轮 27/27）补齐进程规则 `quarantine` 非破坏性身份与摘要绑定二进制捕获、`Alerts.vue` 证据弹窗一键拉取及集中取证库 `process_sample` 端到端拉取与完整校验下载（并纳入双架构生产 Chromium E2E）；实机大样本取证边界待复核。 |
| BKL-008 | IN_PROGRESS | 已随 PR #88（`cd459f8a`，`main` CI `50494992994` 27/27）在 Agent `filewatch.Status`、服务端 `FileWatchService` 与 `FileWatchStatus.vue` 补齐 `uncovered_roots`（未覆盖根目录）与 `skipped_dirs`（隐藏/超深/预算跳过子目录）端到端审计展示；现场目录范围与队列溢出后实际恢复覆盖仍待补证。 [功能验收](DESIGN-ACCEPTANCE.md#文件事件可选引擎与特征库增量) |
| BKL-011 | NEEDS_DECISION | Windows Server 2022／2025 的原生处置与恢复通过。现场 RDP／SMB、外部身份源及其他登录类型按启用范围验收。 [功能验收](DESIGN-ACCEPTANCE.md#本地口令检测与-windows-登录防护) |
| BKL-012 | NEEDS_DECISION | Linux 双架构有限字典和双库结果契约通过。候选及算法更新策略、目标身份源仍待确认。 [功能验收](DESIGN-ACCEPTANCE.md#本地口令检测与-windows-登录防护) |
| BKL-013／014 | IN_PROGRESS／WAIT_VALIDATION | [PR #105](backlog/BKL-038.md#2026-12-30-主机状态与扫描回执) 补充平台检查项及过期提示。已随 PR #89（`5ca374f4`，`main` CI `50501362610` 首轮 27/27）在 `PlatformHealthService` 与 `PlatformHealthPanel.vue` 补齐 ClamAV / 原生 YARA / SCAP 可选引擎逐态就绪矩阵、默认未启用边界与 Prometheus 指标；交付配置、实际特征效果及业务样本限制仍待现场验收。 [功能验收](DESIGN-ACCEPTANCE.md#文件事件可选引擎与特征库增量) |
| BKL-015 | IN_PROGRESS | [覆盖复核](backlog/BKL-038.md#2026-12-30-特征库同步明细和实际核查范围) 可筛选完成但有跳过或覆盖限制的回执。[PR #105](backlog/BKL-038.md#2026-12-30-主机状态与扫描回执) 补充扫描预算与逐主机回执。已随 PR #88（`cd459f8a`，`main` CI `50494992994` 27/27）在 `virusscan/engine.go` 与 `Virus.vue` 对未展开归档（`archive_not_expanded`）、超 2 MiB 前缀截断（`rule_prefix_truncated`）及超 50 MiB 内置规则上限（`rule_size_limit`）显式记录问题项并展示中文边界说明；实机复杂样本与大文件压测待现场复核。 |
| BKL-019 | IN_PROGRESS | 已随 PR #88（`cd459f8a`，`main` CI `50494992994` 27/27）在 `VendorAdvisoryService.state()` 与 `Libraries.vue` 聚合展示 `total_cves`、`mapped_rules`、`metadata_only_documents`、`unmapped_document_ratio` 与「仅元数据」标识；目标系统特定发行版映射与厂商签名策略待现场确认。 |
| BKL-020 | WAIT_VALIDATION | [本轮验证](backlog/BKL-038.md#2026-12-30-社区特征同步和-centos-7-候选) 已按在途指令去重，开发服主机心跳已同步。[覆盖复核](backlog/BKL-038.md#2026-12-30-特征库同步明细和实际核查范围) 可分页核对主机上报版本与指令状态。已随 PR #82（`e6013e1f`）在主机列表/详情补齐逐主机 `virus_db_version` 与最近特征库更新命令状态/时间，双库测试通过，待审阅复核。 [功能验收](DESIGN-ACCEPTANCE.md#主机详情的版本与资源状态) |
| BKL-021／022 | IN_PROGRESS | [本轮验证](backlog/BKL-038.md#2026-12-30-社区特征同步和-centos-7-候选) CentOS 7 新增账户与日志共 9 项只读候选，待真机验证。[覆盖复核](backlog/BKL-038.md#2026-12-30-特征库同步明细和实际核查范围) 矩阵按有效版本条件和启用项统计，未匹配系统可直达目录。已随 PR #89（`5ca374f4`，`main` CI `50501362610` 首轮 27/27）在 `BaselineComplianceService`/`BaselineCompliance.vue` 补齐 `evidenceSummary`（自动配置核查 vs 纯人工取证与复核进度显式拆分），并新增 `GET /api/baseline/os-matrix` 及 `BaselineTemplates.vue` 系统/发行版基线覆盖矩阵；拟交付系统的现场人工证据与其余发行版原生候选包待验收。 [功能验收](DESIGN-ACCEPTANCE.md#合规规则包与-scap-原生核查) |
| BKL-023 | WAIT_VALIDATION | 三平台已核对受控 Profile 的 SCC 实际输出、回执和历史证据，拟交付 Profile 和探针适用性待验。 [功能验收](DESIGN-ACCEPTANCE.md#合规规则包与-scap-原生核查) |
| [BKL-026](backlog/BKL-026.md) | WAIT_VALIDATION | 已随 PR #82（`e6013e1f`）补齐人工终止进程控制台入口与回执追踪、配置修复派发阶段/超时区分/迟到成功显示，并随 PR #83（`79933d20`，`main` CI `50426203770` 27/27）补齐端到端手动 IP 封禁/解封（`BLOCK_IP`/`UNBLOCK_IP`，Agent Linux/Windows + Server + Console），真实集群/真机演练待复核。 [状态补证](backlog/BKL-026.md#2026-12-11-配置修复回滚超时与迟到结果) |
| BKL-032 | WAIT_VALIDATION | [PR #103 本地复核](DESIGN-ACCEPTANCE.md#审计筛选与升级选机复核) 已补充粘贴 ID 与逐台核对。[本地升级增量](backlog/BKL-026.md#2026-12-29-bkl-032-旧版接入与灰度升级) `d089c4d` 补充 Linux 保留身份更新、跨平台包和按组筛选。已随 PR #82（`e6013e1f`）补齐升级批次 `GET /api/upgrade/batches` 及逐主机结果分类（离线待派发/成功/已回退/需人工检查/超时待确认）与版本分布在线标记，真实候选与断电恢复待现场复核。 [功能验收](backlog/BKL-026.md#2026-12-11-升级批次的派发与逐主机结果) |
| BKL-034 | WAIT_VALIDATION | 双库已核对预置原始日志批次在提交前后中断并重放去重，并已随 PR #90（`78499b18`，`main` CI `50510971219` 首轮 27/27）补齐 `logcollect/conservation_test.go` 交付受阻游标保留、恢复零丢零重及截断/轮转 `rotation_gap_possible` 守恒回归。真实断线期间的源轮转、磁盘满和长时积压仍待现场对账。 [功能验收](DESIGN-ACCEPTANCE.md#来源治理与原始日志) |
| BKL-039 | IN_PROGRESS | 双库双架构的冷恢复、新部署与中断续跑通过，已核对旧 Agent 身份和会话。跨主机异地实操及实际负载的 RPO／RTO 待验。 [功能验收](DESIGN-ACCEPTANCE.md#集中取证报表与恢复切换) |
| BKL-040 | NEEDS_DECISION | 完整检查点恢复通过，检查点之间的事务缺少连续回放。需确认允许的数据丢失量和停机时间，以及是否要求 PostgreSQL 连续 WAL 恢复。 [功能验收](DESIGN-ACCEPTANCE.md#集中取证报表与恢复切换) |
| BKL-041 | WAIT_VALIDATION | 同宿主双副本和依赖重启通过。跨宿主、依赖高可用接入、共享卷与入口切换待验。 [功能验收](DESIGN-ACCEPTANCE.md#集中取证报表与恢复切换) |
| BKL-045 | WAIT_VALIDATION | 已随 PR #82（`e6013e1f`）、PR #84（`f3f091bd`）、PR #93（`2e9b0662`，`main` CI `50530053487` 首轮 27/27）、PR #95（`f92ec20b`，`main` CI `50538964664` 首轮 27/27）及 PR #96（`f760f54d`，`main` CI `50542233538` 首轮 27/27）补齐单机与全网在线 Agent 资源退避、离线队列淘汰/拒收、工作目录预算、隔离灾后对账状态及配置防篡改恢复可见性，现场长稳与真实规模待验。 [功能验收](DESIGN-ACCEPTANCE.md#主机详情的版本与资源状态) |
| BKL-049／050 | WAIT_VALIDATION | 已随 PR #90（`78499b18`，`main` CI `50510971219` 首轮 27/27）补齐离线全栈依赖与镜像 SBOM 审计工具（`deploy/release/sbom-audit.mjs` 覆盖 Go/Maven/npm/Dockerfile 并纳入双层 CI），以及 `BKL-003`/`009`/`014`/`050` 进程/跨平台文件防篡改/内置病毒检出效果与零误报基准测试；真实威胁样本库、实时 CVE 可利用性评估与现场效果验收待续。 |
| BKL-054 | WAIT_VALIDATION | 已核对 v0.0.4 历史发布元数据和精确 CI。后续候选的成品与交付验收单独记账。 [29 项验收总表](DESIGN-ACCEPTANCE.md#29-项验收总表) |
| BKL-035 | IN_PROGRESS | [PR #103 本地复核](DESIGN-ACCEPTANCE.md#审计筛选与升级选机复核) 已补充组合筛选及单条策略指令反查入口。已随 PR #83（`79933d20`，`main` CI `50426203770` 27/27）与 PR #87（`3e73a31e`，`main` CI `50486359571` 首轮 27/27）补齐规则变更审计与策略同步批次/单条 `policy_sync` 指令双向追溯（`GET /api/protect/policy-syncs` + 双库集成测试 + 修复 `System.vue` 审计行 `action` 映射并通过双架构生产 Chromium E2E 实测），待审阅复核。 [设计验收](DESIGN-ACCEPTANCE.md#关键审计与告警通知) |
| BKL-037 | IN_PROGRESS | PR #73 与 PR #78（`REV-016`）已合入，`WebhookReceiptIntegrationTest` 已在 SQLite 与 PostgreSQL `schema` CI 中均通过（3/3）；真实机器人收信与现场通道演练待验。 [设计验收](DESIGN-ACCEPTANCE.md#关键审计与告警通知) |
| BKL-027 | IN_PROGRESS | 已经 PR #74 合入 `main`（`5676566cc8349192b3292be4e87e06765905c910`，合并后 `main` CI `47823682587` 27/27 通过）；200/2000 台规模现场压测待续 |
| BKL-047 | IN_PROGRESS | 已经 PR #75 合入 `main`（`e60505c0034ad60bbb4bac4055c1d5fa7413a968`，合并后 `main` CI `47835136285` 27/27 通过）；全平台八域保留、归档与引用保护等实现及证据见 [112 号](../112-全平台数据保留生命周期、容量监控与安全归档清理规范.md#4-合并与交接证据)，大规模长周期归档待现场验收 |
| [BKL-038](backlog/BKL-038.md) | IN_PROGRESS | [本轮验证](backlog/BKL-038.md#2026-12-30-社区特征同步和-centos-7-候选) 社区特征单次同步及 CentOS 7 候选已在开发服复核。[PR #105](backlog/BKL-038.md#2026-12-30-主机状态与扫描回执) 补充主机状态刷新和检出定位。PR #101 已合入本轮增量。`97d2df6` 增加社区哈希预览、单次导入、计划及大库发布优化，隔离双库和 Linux x64 Agent 已验证，长期观察及误报复核待续。`b8b9ab8` 避免窗口隐藏时改写历史，Windows 最小化待现场复核。主机分组、注册入组、心跳样本、硬件与网络、特征同步和核查记录增量待复核。原分页能力已经 PR #72 合入 `main`（`5d05d3379cc1358f01b355126af570a26b1ee577`，分支 CI `47714247784` 27/27 通过）；超大数据规模现场验收待续 |
| BKL-055 | IN_PROGRESS | 已经 PR #71 合入 `main`（`ac141a98b6c969463be5636858ce2538ca6aed70`，CI `47676831518` 27/27 通过）；多发行版与现场效果验收待续 |
| BKL-044～046 | WAIT_VALIDATION | `BKL-044` 隔离探针间歇连通根因已定位并随 PR #85（`78e4aa20`，`main` CI `50436335343` 首轮 27/27 通过）修复：PR #83 四元组诊断在 `50426203770`/`50432129982` 连续 3 次确证 GitHub Runner 偶发将 `api.github.com` 解析为回环 `127.0.0.2` 命中预期 `-o lo -j RETURN`，PR #85 强制筛选非回环外部 IPv4:443 探针后 6/6 原生隔离作业首轮全绿；实际系统、规模稳定性和现场外部服务仍待现场验收。 [PR #85](https://github.com/wybroot/alinksec/pull/85) · [系统验收记录](../76-系统适配与规模验收.md#原生稳定性回归) |

其他能力与验收事项继续从 [85 号总台账](../85-设计目标覆盖与补齐总台账.md) 按需读取。
