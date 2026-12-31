# 当前交接状态

更新日期：2026-12-31。产品文档基线：v0.0.4。

## 当前工作与同步范围

- 用户确认 ALinkSec、测试机器和存储均为自有。本轮继续按防御性开发和自测范围工作，不产出攻击工具。数据完整性以每个版本绑定的签名凭据、来源配置指纹和有效期为参考，发现不符即停止采用或重试。
- 已将统一范围声明写入根目录 [AGENTS.md](../../AGENTS.md#scope-of-development-and-self-testing)。后续每次开发、验证、委派、进度交接和最终交接都必须携带“ALinkSec 是用户自研并自有的终端安全产品，涉及的机器、测试主机和存储均由用户拥有。本任务只用于防御性产品开发、数据完整性校验和自测，不涉及未授权目标、攻击工具或攻击属性。”同时仍须按具体动作独立核对适用规则。
- PR #114 已将实现提交 153da4756595ab25f9ea85f967a3427e51f31e11 和文档提交 d662b3f4acaeb2727d4a072f4c2e61dbf355dd02 合入 main，合并提交为 63785cd4c8c90f4e7dd7397ae2058cecd6e8abb4。恢复时核对该合并提交与 main 的祖先关系。只做本地验证，不触发 CI。
- REV-015、REV-025 与 REV-027 已按原条件关闭。勒索规则移动端逐规则覆盖、基线来源、基线模板和 SCAP 审核页共享失效判定均已复核，服务端按版本自身凭据阻止无效重试。窄屏来源页直接显示版本状态和历史记录。
- 本轮没有更换开发服 PKI、发布内容或 Agent，没有向真实主机派发任务。开发服 Docker 预览恢复运行，局域网 HTTPS 和 h2 通过，在线主机保持同步。
- 28 项 REV 中 21 项 CLOSED，7 项 VERIFY。[未解决事项](OPEN-ISSUES.md)

## 2026-12-31 REV-015 关闭复核

- REV-015 已按移动端覆盖展示条件改为 `CLOSED`。本轮只在用户自有 ALinkSec 开发服、测试主机和存储上做防御性本地自测，未执行真实终止或隔离，也未触发 CI。
- `web/test/protection-coverage.test.js` 通过 3/3。使用已构建的临时前端运行 `review-acceptance-browser.mjs`，完整回放 29 个场景通过，REV-015 场景、错误和意外请求均通过，产物位于 `.tmp/rev015-20261231/artifacts/result.json`。
- 回放覆盖桌面及 390×844 移动端的 PR-0010／PR-0011 逐规则状态、有效动作和原因展示。Agent Go 定向测试因本机无法访问 `proxy.golang.org` 且缺少两个模块缓存未启动到编译阶段，未将网络阻断记为通过。开发服 Web 容器保持 healthy，服务端和现有数据未变更。

## 2026-12-31 REV-024 关闭复核

- REV-024 已按三个关闭条件改为 `CLOSED`。本轮只在用户自有 ALinkSec 开发服、测试主机和存储上做防御性本地自测，未向真实主机派发取证任务，未更换 PKI、Agent 或发布内容，也未触发 CI。
- `web/test/console-boundaries.test.js` 通过 8/8。临时 Vite 构建后，`web/test/review-acceptance-browser.mjs` 在 Chromium 中完整回放 29 个场景并通过，REV-024 场景、错误和意外请求均通过，产物位于 `.tmp/rev024-20261231-085739/artifacts/result.json`。
- 回放覆盖首次加载禁用过期目标及原因、页面停留期间过期后保留用途并禁止提交、恢复在线后刷新继续操作，以及提交在途失联时服务端拒绝并刷新提示。独立 `evidence-browser.mjs` 因缺少 `.tmp/evidence-collection-fixtures` 未运行，未伪造 fixture。开发服后端已恢复，HTTPS 健康检查正常，Web 容器恢复 healthy，在线测试主机和现有数据未变更。

## 历史记录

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

1. REV-028 仍待 Windows、ARM64、真实 systemd 安装及存量证书轮换的现场验证。其他 6 项按 [未解决事项](OPEN-ISSUES.md) 的单项条件继续复核，保留各项现场边界。
2. 第 25～27 项现场验收（真机系统适配、规模与长稳压测、真实外部通知机器人与现场安全源/补丁演练）按用户决定延期，第 28 项在当前全新部署范围不适用；后续版本发布与生产部署需等待用户独立指示。 [现场交付条件](../80-发版准备与现场交付.md#现场待验收记录)

同步前按 [恢复顺序](README.md#恢复顺序) 核对工作区、当前分支及本地未合并提交。
