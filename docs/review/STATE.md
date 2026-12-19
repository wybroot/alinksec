# 当前交接状态

更新日期：2026-12-19。产品文档基线：v0.0.4。

## 角色与源码基线

- 2026-12-19 实现 Agent 连续合入 19 个修复/完善批次（PR #78～#96），`main` 最新软件合并基线为 `f760f54d85f3f869248a6c7dac8444e1071d8e96`（PR #96），最新精确 `main` CI [50542233538](https://github.com/wybroot/alinksec/actions/runs/50542233538) **首轮 27/27 通过**（PR #91～#96 连续 6 个合并后 `main` CI 均首轮 27/27 零重跑通过），本地 `main` 已快进对齐 `origin/main`。
  - **PR #78**（`REV-016` 通知测试/重试审计边界与测试编号核对 + Ubuntu 24.04 `sudo` Launchpad SHA256 固定）：合入 `5766337a302ba151ee448d499988a16e05d90251`，分支 CI [50347012147](https://github.com/wybroot/alinksec/actions/runs/50347012147) 27/27、合并后 `main` CI [50351317034](https://github.com/wybroot/alinksec/actions/runs/50351317034) 27/27。
  - **PR #79**（`REV-020`／`REV-023` 已有业务结果收敛、迟到 ACK 保留、旧去重账本兼容、中断升级收尾、开放流升级回执重试及 PostgreSQL CI 补入）：合入 `2b63d700c5e0cc12262861e88b332a5805255b1f`，分支 CI [50352779881](https://github.com/wybroot/alinksec/actions/runs/50352779881) 首轮 27/27、合并后 `main` CI [50359173912](https://github.com/wybroot/alinksec/actions/runs/50359173912)（重跑 `BKL-044` arm64 瞬态后）27/27。
  - **PR #80**（`REV-015`／`REV-017`／`REV-018` 移动端逐规则覆盖明细与 Linux 登录日志交付受阻/停滞降级就绪）：合入 `ebfa72f9e50083bc887435bbce99acac5b5444b9`，分支 CI [50359859595](https://github.com/wybroot/alinksec/actions/runs/50359859595) 27/27、合并后 `main` CI [50369980668](https://github.com/wybroot/alinksec/actions/runs/50369980668) 首轮 27/27。
  - **PR #81**（`REV-024`～`REV-027` 取证 120s 心跳时钟校验、基线上游信任配置一致判定、SCAP 系统版本适用性与说明、弱口令覆盖受控分页与过期详情一致）：合入 `7c881bccb0b067c3d9396728cb8477ba8d00b077`，分支 CI [50370867313](https://github.com/wybroot/alinksec/actions/runs/50370867313) 27/27、合并后 `main` CI [50375808880](https://github.com/wybroot/alinksec/actions/runs/50375808880) 27/27。
  - **PR #82**（`REV-022` 主机进程手动终止入口/回执追踪与 Linux `pidfd_open` `ENOSYS` 失败闭合，`BKL-010`/`BKL-020`/`BKL-045` 主机策略版本/特征库版本与更新终态/Agent 资源自适应，`BKL-026` 配置修复派发阶段与迟到成功，`BKL-032` 升级批次与逐主机结果）：合入 `e6013e1f1551ac4974ebb222435407e459c5e2dc`，分支 CI [50380280151](https://github.com/wybroot/alinksec/actions/runs/50380280151) 27/27、合并后 `main` CI [50386884645](https://github.com/wybroot/alinksec/actions/runs/50386884645) 首轮 27/27。
  - **PR #83**（`BKL-035` 规则变更审计与策略同步批次/单条 `policy_sync` 指令双向追溯；`BKL-026` 端到端手动 IP 封禁/解封 `BLOCK_IP`/`UNBLOCK_IP`；`BKL-044` 探针四元组与 `iptables -nvL` 计数器诊断）：合入 `79933d20027cbf4e856463043c5671f6505647d0`，分支 CI [50423455463](https://github.com/wybroot/alinksec/actions/runs/50423455463) 首轮 27/27、合并后 `main` CI [50426203770](https://github.com/wybroot/alinksec/actions/runs/50426203770)（Attempt 1 捕获 `BKL-044` 回环探针根因后，Attempt 2）27/27。
  - **PR #84**（`BKL-045` Agent 人工暂停采集状态实时回传与主机详情区分展示；主机详情配置防篡改副本恢复/受阻状态展示）：合入 `f3f091bd3f9921ce71807538bbf354af3e36409d`，分支 CI [50426916099](https://github.com/wybroot/alinksec/actions/runs/50426916099) 首轮 27/27（合并后 `main` CI [50432129982](https://github.com/wybroot/alinksec/actions/runs/50432129982) 26/27，仅 `system-acceptance (arm64)` 再次复现 `127.0.0.2` 回环探针，随后由 PR #85 根治并整树通过 27/27）。
  - **PR #85**（`BKL-044` 根因修复：`TestNativeIsolationLifecycle` 强制筛选并校验非回环外部 IPv4:443 探针，跳过 GitHub Runner 偶发解析到的 `127.0.0.2`）：合入 `78e4aa203051dcfe522100285b1569ffe5dd5467`，分支 CI [50432329221](https://github.com/wybroot/alinksec/actions/runs/50432329221) 首轮 27/27、合并后 `main` CI [50436335343](https://github.com/wybroot/alinksec/actions/runs/50436335343) 首轮 27/27。
  - **PR #86**（`BKL-004` 进程二进制非破坏性身份与摘要绑定样本捕获：`process_capture.go` 在 `kill` 前核验进程实例并防 TOCTOU/替换/超限/进程已退出，`ProtectionPolicyValidator` 支持 `process` 规则 `quarantine` 动作校验，`Alerts.vue` 展示捕获成功/失败证据弹窗）：合入 `686d63cd26f7b3ccdd5d5fe6c4741245710bbd6a`，分支 CI [50474952999](https://github.com/wybroot/alinksec/actions/runs/50474952999) 首轮 27/27、合并后 `main` CI [50477159872](https://github.com/wybroot/alinksec/actions/runs/50477159872) 首轮 27/27。
  - **PR #87**（生产 Chromium E2E 验收套件 `web/test/review-acceptance-browser.mjs` 接入双架构 CI，覆盖 `REV-015`/`016`/`017`/`018`/`022`/`024`/`027` 与 `BKL-004`/`010`/`020`/`026`/`032`/`035`/`037`/`045` 真实浏览器流程，并修复其捕获的 `System.vue` `loadAudit()` 丢失 `action` 字段导致「查看同步批次」按钮不渲染的缺陷）：合入 `3e73a31e736e521692d41c96339a8aead78f40d1`，分支 CI [50483393747](https://github.com/wybroot/alinksec/actions/runs/50483393747) 27/27、合并后 `main` CI [50486359571](https://github.com/wybroot/alinksec/actions/runs/50486359571) 首轮 27/27。
  - **PR #88**（CI 提速与 `BKL-008`/`BKL-015`/`BKL-019` 透明化补齐：`.github/workflows/ci.yml` 增加非 `main` 分支 `concurrency` 自动取消、`pull_request` `paths-ignore: ['**/*.md']`、9 处 Playwright Chromium `~/.cache/ms-playwright` 缓存与步骤名修复并完整保留 27 Job 发布门禁；`BKL-008` 文件事件监控 `uncovered_roots`/`skipped_dirs` 端到端统计展示；`BKL-015` 病毒扫描显式记录 `archive_not_expanded`/`rule_prefix_truncated`/`rule_size_limit`；`BKL-019` 厂商公告 `total_cves`/`mapped_rules`/`metadata_only_documents`/`unmapped_document_ratio` 统计与「仅元数据」标识）：合入 `cd459f8ae964fa3114ffc57649b594e298b54f9e`，分支 CI [50490859310](https://github.com/wybroot/alinksec/actions/runs/50490859310) 27/27、合并后 `main` CI [50494992994](https://github.com/wybroot/alinksec/actions/runs/50494992994) 27/27。
  - **PR #89**（`BKL-013`/`BKL-021`/`BKL-022` 补齐与 CI SQLite 锁抖动根治：`BKL-013` 平台健康新增 ClamAV/原生 YARA/SCAP 可选引擎逐态就绪矩阵与 Prometheus 指标；`BKL-021` 合规条款评估新增 `evidenceSummary` 拆分自动配置检查、纯人工取证与人工复核进度；`BKL-022` 新增 `GET /api/baseline/os-matrix` 及模板页按需系统/发行版覆盖矩阵；根治 `operations-smoke.py` `sqlite-maintenance` `.timeout 10000` 与 `AuditReliabilityIntegrationTest` SQLite `transaction_mode=IMMEDIATE` 锁冲突）：合入 `5ca374f4055dd39b0b3495758fef79ae1777f428`，分支 CI [50499062635](https://github.com/wybroot/alinksec/actions/runs/50499062635) 首轮 27/27、合并后 `main` CI [50501362610](https://github.com/wybroot/alinksec/actions/runs/50501362610) 首轮 27/27。
  - **PR #90**（双层 1 分钟 `Fast CI` + `BKL-049` 全栈 SBOM 审计 + `BKL-003`/`009`/`014`/`034`/`050` 自动化效果与守恒基准 + PR #88–#89 Chromium E2E：新增 `.github/workflows/ci-fast.yml` 面向开发分支 1 分钟全栈快检，`ci.yml` 收窄 `push` 至 `main` 同时 100% 保留 27 项发布门禁与 `pull_request`/`workflow_dispatch`；新增离线确定性 `deploy/release/sbom-audit.mjs` 校验 Go/Maven/npm/Dockerfile 并接入双层 CI；新增进程检出 vs 12 类正常运维零误报对照、跨平台 Linux/Windows 文件防篡改恢复矩阵、内置病毒检出与边界矩阵、原始日志阻断/轮转守恒测试，并扩展 `review-acceptance-browser.mjs` 覆盖 `BKL-008`/`013`/`022`）：合入 `78499b183026d43c72c281da53bc74bcbb0e0201`，Fast CI [50506043568](https://github.com/wybroot/alinksec/actions/runs/50506043568) 57s 3/3、合并前全量 CI [50506163511](https://github.com/wybroot/alinksec/actions/runs/50506163511) 27/27、合并后 `main` CI [50510971219](https://github.com/wybroot/alinksec/actions/runs/50510971219) 首轮 27/27。
  - **PR #91**（生产 Chromium E2E 验收套件收口：扩展 `web/test/review-acceptance-browser.mjs` 补齐 `REV-025` 基线上游信任配置变更状态、`REV-026` SCAP 正式核查 OS 版本不匹配主机禁选、`BKL-015` 病毒扫描未展开归档与 2 MiB 前缀截断标签、`BKL-019` 厂商公告仅元数据未映射占比与标签、`BKL-021` 等保条款自动配置 vs 纯人工证据边界，至此全部 11/11 `VERIFY` 缺陷及 PR #82～#89 前端能力均具备双架构生产 Chromium E2E 实测证据）：合入 `31db5110e554a0d7b8ab1cdf597568b455e90571`，分支全量 CI [50516167200](https://github.com/wybroot/alinksec/actions/runs/50516167200) 首轮 27/27、合并后 `main` CI [50518641772](https://github.com/wybroot/alinksec/actions/runs/50518641772) 首轮 27/27。
  - **PR #92**（`BKL-004` 进程二进制捕获样本接入集中取证库 + `BKL-043` 端到端实测时延分位与边界观测 + `go vet ./...` 启用：新增 `guard.ExportProcessSample`、`comm/evidence.go` `process_sample` 零迁移链路、`Alerts.vue` 一键拉取与 `EvidencePanel.vue` 按需选择器；新增 `LatencyTelemetryService` 256 样本有界环形观测、`PlatformHealthPanel.vue` 与 Prometheus `alinksec_platform_latency_*` 导出）：合入 `31a32095b8ef8feea96039ab08e5087b5e1fb290`，Fast CI [50522176061](https://github.com/wybroot/alinksec/actions/runs/50522176061) 3/3、分支全量 CI [50522327036](https://github.com/wybroot/alinksec/actions/runs/50522327036) 27/27、合并后 `main` CI [50526965089](https://github.com/wybroot/alinksec/actions/runs/50526965089) 首轮 27/27。
  - **PR #93**（`BKL-043` 诱饵/勒索单调响应时延埋点 + `BKL-028`/`029`/`045` Agent 离线队列淘汰与工作目录预算遥测透传至主机详情 + 根治 `deploy/tests/firewall-local.mjs` 9443 端口关闭竞态）：合入 `2e9b0662437029123a34ab4033bda0bebf33e94c`，Fast CI [50527383316](https://github.com/wybroot/alinksec/actions/runs/50527383316) 3/3、分支全量 CI [50527549388](https://github.com/wybroot/alinksec/actions/runs/50527549388) 首轮 27/27、合并后 `main` CI [50530053487](https://github.com/wybroot/alinksec/actions/runs/50530053487) 首轮 27/27。
  - **PR #94**（`BKL-031`/`048` 全网 Agent mTLS 证书到期与轮换待激活巡检域 `certificates` + `BKL-017`/`048` 在线主机六类资产采集新鲜度矩阵 + `deploy/health_watchdog.py` 转发故障子域根因 + 根治 `TestBKL001_EventDrivenDetectionAndDedupWithPolling` `/proc/<pid>/cmdline` 可见竞态）：合入 `266d2a10d4e92a51e0c50234872a30588a610996`，Fast CI [50533001201](https://github.com/wybroot/alinksec/actions/runs/50533001201) 3/3、分支全量 CI [50533001263](https://github.com/wybroot/alinksec/actions/runs/50533001263) 首轮 27/27、合并后 `main` CI [50535569619](https://github.com/wybroot/alinksec/actions/runs/50535569619) 首轮 27/27。
  - **PR #95**（`BKL-016` Agent 启动病毒隔离灾后对账状态 `quarantine_reconcile` 随 `agent-resources` 与 Prometheus 指标上报并在主机详情区分展示「待人工复核/元数据损坏/自动修复」）：合入 `f92ec20b87a31b0a352c67e3f85cbf93fe1fecc2`，Fast CI [50535874197](https://github.com/wybroot/alinksec/actions/runs/50535874197) 3/3、分支全量 CI [50535874905](https://github.com/wybroot/alinksec/actions/runs/50535874905) 首轮 27/27、合并后 `main` CI [50538964664](https://github.com/wybroot/alinksec/actions/runs/50538964664) 首轮 27/27。
  - **PR #96**（`BKL-048`/`016`/`028`/`029` 平台健康新增全网在线 Agent 运行态/队列压力/目录超限/隔离对账汇总 `agentRuntimeHealth`、Prometheus `alinksec_platform_agent_runtime_hosts` 与控制台聚合卡片）：合入 `f760f54d85f3f869248a6c7dac8444e1071d8e96`，Fast CI [50539299827](https://github.com/wybroot/alinksec/actions/runs/50539299827) 3/3、分支全量 CI [50539301150](https://github.com/wybroot/alinksec/actions/runs/50539301150) 首轮 27/27、合并后 `main` CI [50542233538](https://github.com/wybroot/alinksec/actions/runs/50542233538) 首轮 27/27。
- 历史基线：BKL-051（PR #76 `34325e82`）、BKL-044 诊断（PR #77 `662ec12f`）、BKL-047（PR #75 `e60505c0`）均保留原始范围。

## 当前结论

- 累计 27 项 REV，16 项已 `CLOSED`，**11 项全部处于 `VERIFY`（0 项 `OPEN`）**，待审查 Agent 按各卡关闭条件独立复核关闭（实现 Agent 不直接关闭 `REV-*`）。 [未解决事项](OPEN-ISSUES.md)
- 原 4 项 `OPEN` 页面/API 缺陷（`REV-024`～`REV-027`）已由 PR #81 修复并推进至 `VERIFY`；`REV-015`、`REV-016`、`REV-017`、`REV-018`、`REV-020`、`REV-022`、`REV-023` 均已完成缺口补齐并随 PR #78/#79/#80/#82 合入 `main`，状态保持 `VERIFY`。
- `DESIGN-ACCEPTANCE.md` 1～24 项中已识别的全部具体软件缺口均已完成实现与双库/原生/前端验证并合入 `main`：
  - PR #82：主机详情真实策略版本（`BKL-010`）、逐主机特征库版本与更新状态（`BKL-020`）、Agent 资源自适应退避/采样状态（`BKL-045`）、配置修复派发阶段/超时/迟到成功（`BKL-026`）、升级批次逐主机结果（`BKL-032`）。
  - PR #83：规则变更审计与策略同步批次/单条 `policy_sync` 指令双向追溯（`BKL-035`）、端到端人工 IP 封禁/解封（`BKL-026`，Server + Agent Linux/Windows + Console）。
  - PR #84：Agent 人工暂停采集状态实时回传与展示（`BKL-045`）、主机详情配置防篡改副本恢复/受阻状态区分展示（设计验收第 3 项）。
  - PR #86：`BKL-004` 进程规则 `quarantine` 非破坏性二进制样本捕获（严格身份与 SHA-256 绑定，进程退出/文件替换/超限时显式失败闭合，不复用病毒删除语义）。
  - PR #87：新增生产包双架构 Playwright Chromium E2E 验收套件（`web/test/review-acceptance-browser.mjs`，产出截图与 `result.json` 至 `browser-validation-<arch>`），并修复其检出的 `System.vue` `loadAudit()` 遗漏 `action` 字段缺陷。
  - PR #88：`BKL-008`（文件事件监控 `uncovered_roots`/`skipped_dirs` 端到端审计范围）、`BKL-015`（病毒扫描 `archive_not_expanded`/`rule_prefix_truncated`/`rule_size_limit` 显式未覆盖记录与说明）、`BKL-019`（厂商公告 `metadata_only_documents`/`unmapped_document_ratio` 统计与「仅元数据」标注），以及 CI 并发控制与 Playwright 缓存提速。
  - PR #89：`BKL-013`（ClamAV/YARA/SCAP 可选引擎就绪矩阵与 Prometheus 指标）、`BKL-021`（等保条款 `evidenceSummary` 自动/人工运行态证据拆分）、`BKL-022`（`GET /api/baseline/os-matrix` 系统/发行版基线覆盖矩阵），以及两处 CI SQLite 锁抖动根治。至此台账中剩余全部具体 `OPEN` 软件能力缺口均已实现并合入 `main`（转入 `IN_PROGRESS` 待审查/现场复核，0 项具体软件 `OPEN` 遗留）。
  - PR #90：双层 1 分钟 `Fast CI`（`ci-fast.yml`）+ 27/27 `CI`（`ci.yml`）分流落地；`BKL-049` 全栈 Go/Maven/npm/Docker SBOM 审计接入双层 CI；补齐 `BKL-003`/`009`/`014`/`034`/`050` 自动化检出效果、跨平台文件恢复与日志守恒基准测试，并扩展双架构生产 Chromium E2E 覆盖 `BKL-008`/`013`/`022`。
  - PR #91：补齐最后 5 项双架构生产 Chromium E2E 验收（`REV-025`/`REV-026`/`BKL-015`/`BKL-019`/`BKL-021`），全量 11 项浏览器工作流在 `amd64` 与 `arm64` 均首轮通过（`50518641772` 27/27）。
  - `BKL-037` 的 `WebhookReceiptIntegrationTest` 已在 `schema` PostgreSQL CI 作业中持续执行并通过（3/3）。
- `BKL-044`（`TestNativeIsolationLifecycle` 间歇连通）**根因已定位并修复**（PR #85 `78e4aa20`）：PR #83 新增的四元组与 `iptables -nvL` 计数器诊断在 `50426203770`（`build-and-test (amd64)`：`tuple=127.0.0.1:38980->127.0.0.2:443`，真实外网流量已丢弃 `26 pkts 12948 bytes DROP`）与 `50432129982`（`system-acceptance (arm64)` Attempt 1 `127.0.0.1:59708->127.0.0.2:443`、Attempt 2 `127.0.0.1:45706->127.0.0.2:443`）连续 3 次确证 GitHub Runner 偶发将 `api.github.com` 解析为回环地址 `127.0.0.2`，命中隔离规则中预期的 `-o lo -j RETURN`。PR #85 强制校验非回环外部 IPv4 探针（含单测）后，分支 CI `50432329221` 与合并后 `main` CI `50436335343` 均首轮 27/27 通过（6/6 隔离作业全绿）；现场真实 IPv6 与整机断电验收继续按既有现场边界保留。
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

1. 审查 Agent 基于 `main` `f760f54d`（PR #78～#96，PR #91～#96 连续 6 个合并后 `main` CI 均首轮 27/27 零重跑通过，最新精确 `main` CI [50542233538](https://github.com/wybroot/alinksec/actions/runs/50542233538) 首轮 27/27 通过，含覆盖全部 11/11 `VERIFY` 缺陷及全部新增运维/防护能力的双架构生产 Chromium E2E 证据 `browser-validation-<arch>`）逐项复核并决定关闭 `REV-015`～`REV-027`（11 项 `VERIFY`），以及核对相关 `BKL-*` 能力补齐场景。 [未解决事项](OPEN-ISSUES.md)
2. 第 25～27 项现场验收（真机系统适配、规模与长稳压测、真实外部通知机器人与现场安全源/补丁演练）按用户决定延期，第 28 项在当前全新部署范围不适用；后续版本发布与生产部署需等待用户独立指示。 [现场交付条件](../80-发版准备与现场交付.md#现场待验收记录)

## 同步检查

```sh
git status --short --branch
git branch --show-current
git rev-parse HEAD
git fetch origin
git rev-list --left-right --count HEAD...origin/main
git ls-remote origin refs/heads/main
```
