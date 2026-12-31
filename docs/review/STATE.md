# 当前交接状态

更新日期：2026-12-31。产品文档基线：v0.0.4。

## 当前工作与同步范围

- [项目范围](../../AGENTS.md#scope-of-development-and-self-testing)　ALinkSec 是用户自研并自有的终端安全产品，涉及的机器、测试主机和存储均由用户拥有。本任务只用于防御性产品开发、数据完整性校验和自测，不涉及未授权目标、攻击工具或攻击属性。
- 复核起点为 [PR #121](https://github.com/wybroot/alinksec/pull/121) 的 `0c5cc9b128d9da7809a828ecfad21dfeb5e0d0af`。用户授权把控 Agent 兼任实现。`fix/notification-audit-retry` 的 `b3c9593` 已本地提交，恢复时用 `git merge-base --is-ancestor b3c9593 origin/main` 核对合入状态。按用户要求仅本地验证，不触发 CI。
- [REV-016](issues/REV-016.md#2026-12-31-关闭复核) 已按原条件关闭。REV-022/023 已完成双库、浏览器和隔离原生 Agent 补证，现场竞态与离线重连条件仍待验。双库验证通知重试、回执与清理引用，双副本验证命令及清理。审计拒绝前后的记录、临时文件与 Agent 授权状态须一致，发现差异即停止验收。受理后的实际结果仍须查回执和分域记录。28 项 REV 中 24 项 CLOSED，4 项 VERIFY。[未解决事项](OPEN-ISSUES.md)
- 开发预览已更新服务端和 Web。核对 V050 备份、原证书和包清单、本机构建、局域网 HTTPS 与 h2，不符时回退。未升级在管 Agent、发送真实外部通知、发版或部署生产环境。
- 当前工作分支 `fix/rev020-legacy-retry-reference` 有未提交的 REV-020 协议、Agent 去重和服务端重试引用修改。Java 本地测试已通过，Go 依赖下载受阻，REV-020 保持 `VERIFY`。提交前不得把本地修改视为已交接。

## 历史记录

- [PR #123](https://github.com/wybroot/alinksec/pull/123) 已合入 `adce5e1`，补充 REV-022/023 双库、浏览器和隔离原生 Agent 证据。REV-022/023 仍保留真实 PID 复用、离线配置修复重连和现场集群切换边界。

- [PR #121](https://github.com/wybroot/alinksec/pull/121) 已合入 `44f36ef` 和 `6c0a9a6`。[REV-018](issues/REV-018.md#2026-12-31-关闭复核) 已关闭。双库查询结果与 Agent 登录防护快照及桌面、手机回放一致。
- [PR #120](https://github.com/wybroot/alinksec/pull/120) 已合入 `8e8c942` 和 `c465358`。[REV-017](issues/REV-017.md#2026-12-31-关闭复核) 已关闭。[REV-015](issues/REV-015.md#2026-12-31-关闭复核) 和 [REV-024](issues/REV-024.md#2026-12-31-关闭复核) 已更正旧回放范围并补证。
- [PR #114](https://github.com/wybroot/alinksec/pull/114) 的 `63785cd` 已合入上游版本凭据及审核限制。#115 至 #119 仅改文档和 Agent 约束，#117 与 #118 的回放范围以本次更正为准。

- [PR #108](https://github.com/wybroot/alinksec/pull/108) 的 `435af07` 已随 `b1de3ba` 合入。按用户授权执行[单次社区特征同步](backlog/BKL-038.md#2026-12-30-社区特征同步和-centos-7-候选)，1 台已同步，定时同步关闭。CentOS 7 的 3 个候选包共 13 项仍待审核，未下发核查。PR #109 至 #112 只更新审查记录。
- 上轮起点为 [PR #106](https://github.com/wybroot/alinksec/pull/106) 的 `93cf2075957499dc7e8f1e6e50132bbeea699267`，已确认回归 `28547e7` 合入。用户委托继续防御性开发和本地自测。`feat/coverage-review` 的 `386eafb` 补充[特征库同步明细、基线实际启用项及扫描覆盖限制](backlog/BKL-038.md#2026-12-30-特征库同步明细和实际核查范围)。局域网开发预览已更新，核对原库记录、构建和安装包，任一不符则回退。未变更 Agent、数据库结构或发布内容。核对合入状态可用 `git merge-base --is-ancestor 386eafb origin/main`。
- PR #105 时点的源码复核基线为 [PR #105](https://github.com/wybroot/alinksec/pull/105) 合并提交 `5e9084dc8a7289ba2455ed496610cf604a0ba68a`。已核对本地和远端主线。父提交为 #104 的 `aa8af28` 和 `e46e0b0`，合并树与本机验证树相同。GitHub 登录续期已恢复，分支头和合并提交 Actions 运行数均为零。已清理合并分支，保留 `main`、`develop` 和 `mini`。
- [主机状态、平台健康和扫描回执](backlog/BKL-038.md#2026-12-30-主机状态与扫描回执) 的 `6b99e89` 已随 #105 合入。局域网开发预览继续使用已核对的 Web 构建及原 V050 后端。未下发真实任务、变更客户端、发版或部署生产环境。
- 用户委托继续防御性自测。在 `test/scap-enrollment-review` 的 `28547e7` 增加正式任务选机变化回归。[REV-026](issues/REV-026.md#2026-12-30-关闭复核) 按原条件关闭。[REV-028](issues/REV-028.md#2026-12-30-双库复核) 补齐 PostgreSQL 注册、分组和审计验证。核对拒绝前后的任务、指令与原记录，结果不符则停止验收。仅增加测试和交接记录，未改业务代码。已随 PR #106 合入，未触发远端 CI。
- PR #103 源码审查基线为 `4abc6c6e7e71491ac708e9201814405ff84a690a`。[PR #103](https://github.com/wybroot/alinksec/pull/103) 已合入 `main`，父提交为 #102 的 `19785b6` 和集成提交 `16e594d`。合并树与本机验证版本相同。已核对本地和远端主线。用户要求仅在本机验证，分支头及合并提交 GitHub Actions 运行数均为零。
- [操作审计与升级选机](DESIGN-ACCEPTANCE.md#审计筛选与升级选机复核) 增加组合查询、批次反查、窄屏卡片和粘贴 Agent ID 核验。已更新局域网开发预览 Web，保留 V050 服务端、CA 与旧包。未操作在管客户机，未发版或部署生产环境。BKL-035 仍为 IN_PROGRESS，BKL-032 仍为 WAIT_VALIDATION。
- 原功能分支 `e46453d` 已作为集成提交的第二父提交保留。确认两条功能分支均已合并、未受保护且无开放 PR 引用，按预期 SHA 删除。清理后保留 `main`、`develop` 和 `mini`。后两者相对主线分别有 9、17 个未合并提交，`mini` 包含 `develop` 的这 9 个提交。尚未验收这两条开发线。
- [PR #101](https://github.com/wybroot/alinksec/pull/101) 在 `4964e5f` 合入 [SCAP 目标选择](issues/REV-026.md)、[Agent 安装与注册码](issues/REV-028.md)、[主机管理及安全库](backlog/BKL-038.md) 和 [Linux 本机更新与按组升级](backlog/BKL-026.md)。[合并核对记录](backlog/BKL-038.md#2026-12-29-合并与分支清理)
- [PR #102 时点的完整交接快照](https://github.com/wybroot/alinksec/blob/19785b6a7615faae5edbed2c0456a511d604f6a0/docs/review/STATE.md) 保留 12 月 29 日合并前记录、12 月 19 日实施结论及此前 CI 范围。离线可用 `git show 19785b6:docs/review/STATE.md` 查阅。

## 下一步

1. REV-028 仍待 Windows、ARM64、真实 systemd 安装及存量证书轮换的现场验证。其他 3 项按 [未解决事项](OPEN-ISSUES.md) 的单项条件继续复核，保留各项现场边界。
2. 第 25～27 项现场验收（真机系统适配、规模与长稳压测、真实外部通知机器人与现场安全源/补丁演练）按用户决定延期，第 28 项在当前全新部署范围不适用；后续版本发布与生产部署需等待用户独立指示。 [现场交付条件](../80-发版准备与现场交付.md#现场待验收记录)

同步前按 [恢复顺序](README.md#恢复顺序) 核对工作区、当前分支及本地未合并提交。
