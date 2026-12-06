# 未解决事项索引

更新：2026-12-05；源码基线与证据限制见 [STATE.md](STATE.md)。详细事实、修复提交和验收证据只维护在对应单项卡，本文仅作索引。

| ID | 优先级 | 状态 | 问题与实际影响 |
| --- | --- | --- | --- |
| [REV-015](issues/REV-015.md) | P1 | VERIFY | 勒索行为规则的开关与动作未独立执行（已合入 `main` PR #63 `25622762`，分支 CI `47217756608` 27/27 通过，待审） |
| [REV-016](issues/REV-016.md) | P1 | VERIFY | 关键操作先产生效果，后因审计失败返回拒绝（已合入 `main` PR #61 `eb80f058` / PR #62 `866092bc`，CI 27/27 通过，待审） |
| [REV-017](issues/REV-017.md) | P2 | VERIFY | 引擎最强动作被展示为每条规则的有效动作，误导防护判断（已合入 `main` PR #66 `b5e15747`，分支 CI `47276177812` 27/27 通过；`main` CI `47536503613` 26/27 通过，仅 `vendor-advisories` 受外部 Debian tracker 临时缩水阻塞，待审） |
| [REV-018](issues/REV-018.md) | P2 | VERIFY | Linux 登录日志源不可用时，登录防护仍可报告 ready（已合入 `main` PR #66 `b5e15747`，分支 CI `47276177812` 27/27 通过；`main` CI `47536503613` 26/27 通过，仅 `vendor-advisories` 受外部 Debian tracker 临时缩水阻塞，待审） |
| [REV-019](issues/REV-019.md) | P2 | VERIFY | 审计过滤器 finally 中的 return 可吞掉下游异常（已合入 `main` PR #61 `eb80f058`，CI `47203058711` 27/27 通过，待审） |
| [REV-020](issues/REV-020.md) | P1 | VERIFY | 合法重试刷新凭据／时限后被判载荷冲突，失败状态可与实际执行分离（已合入 `main` PR #64 `31f29d46`，分支 CI `47233094987` 与合并 CI `47237180657` 27/27 通过，待审） |
| [REV-021](issues/REV-021.md) | P1 | VERIFY | 非正数 PID 进入 Linux 原始终止调用，可扩大为群体信号（已合入 `main` PR #60 `3e9cbfd8`，CI `47122607097` 27/27 通过，待审） |
| [REV-022](issues/REV-022.md) | P1 | VERIFY | 排队的手动终止指令不绑定进程实例，可命中复用 PID 的新业务进程（已合入 `main` PR #65 `32e8d8ee`，分支 CI `47269847507` 与合并 CI `47275256664` 27/27 通过，待审） |
| [REV-023](issues/REV-023.md) | P1 | VERIFY | 配置修复记录未绑定命令，超时后旧命令仍可派发执行（已合入 `main` PR #64 `31f29d46`，分支 CI `47233094987` 与合并 CI `47237180657` 27/27 通过，待审） |

共 9 项未关闭：0 项 OPEN、9 项 VERIFY（`REV-015～023` 已全部合入 `main`）。既有缺陷均在等待审查 Agent 最终复核关闭；状态：OPEN 待实现；IN_PROGRESS 实现中；VERIFY 已改待审；CLOSED 已按验收条件核对证据。已关闭历史 14 项保持 [83 号记录](../83-项目复查待修复缺陷.md) 的原范围。

## 既有待办，不重复编号

| ID | 原状态 | 后续关注 |
| --- | --- | --- |
| [BKL-026](backlog/BKL-026.md) | WAIT_VALIDATION | 已补 14 类静态矩阵和 SQL 探针；通用终态、业务收尾及中断执行的真实对账待验 |
| BKL-039 | IN_PROGRESS | 已经 PR #68 合入 `main`（CI `47587105770` 27/27 通过）；跨主机异地实操待后续现场验收 |
| BKL-055 | IN_PROGRESS | 分支 `feat/bkl-055-linux-writer-attribution` 实现 Linux `fanotify` + `pidfd` 归因；多发行版与现场效果验收待续 |
| BKL-044～046 | WAIT_VALIDATION | 系统适配、规模稳定性及现场外部服务，保留用户延期范围 |

其他能力与验收事项继续从 [85 号总台账](../85-设计目标覆盖与补齐总台账.md) 按需读取。
