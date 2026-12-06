# Linux 内核 Fanotify 勒索写入者归因与安全响应（BKL-055）

更新日期：2026-12-07；适用版本：v0.0.4。对应待办：[BKL-055](85-设计目标覆盖与补齐总台账.md)，并延续 [86 号文档](86-Linux勒索无证据安全响应.md) 的无证据拒绝误杀原则。

## 1. 适用内核与可信写入者归因机制

针对无 CGO 约束下的 Linux `amd64`/`arm64` 主机（内核 `>= 5.15`，具备 `CAP_SYS_ADMIN` 权限，且受监控目录位于支持 `name_to_handle_at` 与 `fanotify` 目录事件的本地文件系统如 `ext4`/`xfs`/`tmpfs`），[`agent/internal/linuxtrace`](../agent/internal/linuxtrace/native_linux.go) 实现可审核的内核级文件写入归因与安全终止：

- **内核事件源**：使用 `FAN_CLASS_NOTIF | FAN_NONBLOCK | FAN_CLOEXEC | FAN_REPORT_DFID_NAME | FAN_REPORT_PIDFD` 初始化 `fanotify`，对诱饵及加密行为监控树目录（非符号链接，单实例上限 `2048` 目录）标记 `FAN_MODIFY | FAN_CLOSE_WRITE | FAN_MOVED_FROM | FAN_MOVED_TO | FAN_CREATE | FAN_DELETE | FAN_ONDIR | FAN_EVENT_ON_CHILD`。
- **进程实例绑定与防 PID 复用**：
  - 收到文件修改/重命名事件后，基于内核随事件直接颁发的 `pidfd`，在 `PidfdSendSignal(pidfd, 0)` 存活核验前后读取 `/proc/<pid>/stat` 第 22 字段（`starttime` 进程启动时钟滴答，存为 `created_filetime`）与 `/proc/<pid>/exe`，彻底消除仅凭打开句柄或 PID 猜测导致的 TOCTOU 误杀。
  - [`Guard.attributeResponseForRule`](../agent/internal/guard/attrib_linux.go) 要求目标窗口内的全部受影响文件均命中且归属于**同一进程实例**；在执行终止前再次核验实时策略（`kill` / `kill_and_isolate`）、排除清单及最新归因一致，随后通过 `unix.PidfdOpen` + 复核 `/proc/<pid>/stat` & `/proc/<pid>/exe` + `unix.PidfdSendSignal(pidfd, SIGKILL)` + `Poll` 确认退出，同时显式拒绝系统关键进程（`PID <= 1`、Agent 自身及 `/sbin/init` / `systemd`）。
- **状态报告与告警去重**：
  - [`Guard.ProtectionStatus`](../agent/internal/guard/protection_status.go) 在 `linuxtrace` 就绪时报告 `dependency = "linux_fanotify"`、`state = "ready"`，未就绪或降级时如实上报 `linux_writer_unavailable` / `writer_evidence_unavailable`。
  - 服务端 [`SecurityEventService`](../server/alinksec-service/src/main/java/com/alinksec/service/alert/SecurityEventService.java) 对 `linux_writer_evidence` 事件按 `status + reason + pid + created_filetime + files` 计算去重指纹，确保不同进程实例复用同一 PID 或归因状态变化时保留独立告警。

## 2. Fail-Closed 降级与非宣称边界

以下任一情况均拒绝进程终止并降级为仅告警（`kill_and_isolate` 仍按既有策略独立执行主机隔离）：

1. 未运行或未启用监控（`disabled` / 无 root `CAP_SYS_ADMIN` 权限返回 `permission_denied` / 旧内核返回 `unsupported_kernel` / 不支持 `name_to_handle_at` 的文件系统返回 `unsupported_filesystem`）。
2. `FAN_Q_OVERFLOW` 事件队列溢出（`fanotify_queue_overflow`）、目录数超过 `2048`（`dir_capacity_exceeded`）或窗口写记录超过 `4096`（`write_capacity_exceeded`）——立即清空缓冲区并重建干净纪元。
3. 窗口内存在多个不同写入进程或不同进程实例（`ambiguous` / `multiple_writers`）、只读进程或无关邻近目录写入（`no_observed_write`）、写入进程已退出或未取得 `pidfd`（`writer_exited` / `writer_exited_or_nopidfd`）。
4. **明确非宣称边界**：
   - 依赖内核 `FAN_REPORT_PIDFD`（Linux `5.15+`）；`5.15` 以下旧内核、非特权容器或不支持 `name_to_handle_at` 的 FUSE/网络文件系统继续保持 fail-closed 不可用状态，不退回 `/proc/<pid>/fd` 猜测。
   - 不保证在首次修改发生前同步阻断（异步通知型 `FAN_CLASS_NOTIF`），亦不覆盖仅通过已有共享 `mmap` 映射写入且不触发 `modify/close_write/rename` 语义的极端路径；实际多系统（UOS/麒麟等）与生产负载下的误报率/阻断损失仍留待现场与第 25 项联合验收。

## 3. 验证范围

- **跨平台协议与二进制解析单测**：[`agent/internal/linuxtrace/evidence_test.go`](../agent/internal/linuxtrace/evidence_test.go) 覆盖小端序 `DFID_NAME + PIDFD`、`FAN_Q_OVERFLOW`、`FAN_NOPIDFD` 帧解析、含空格与嵌套括号进程名的 `/proc/<pid>/stat` 解析、PID 复用 (`Created` 递增)、系统关键进程拦截、容量上限及并发安全。
- **既有无证据安全响应回归保留**：[`TestNativeLinuxRansomAttribution`](../agent/internal/guard/attrib_linux_test.go) 与 [`linux-ransom-browser.mjs`](../web/test/linux-ransom-browser.mjs) 保持零改动通过。
- **双架构特权内核原生测试（CI `linux-native (amd64/arm64)`）**：[`TestNativeLinuxFanotifyRansomAttribution`](../agent/internal/guard/attrib_linux_fanotify_test.go) 在真实 `root` 环境下覆盖：实时写入精准终止且保留同文件只读进程与邻近业务写入者、重命名归因、只读/邻近写入拒绝、多写入者拒绝、短命已退出进程拒绝、PID 复用错误启动时间拒绝及终止前策略热切换为 `alert_only` 拦截。
- **Java 双数据库指纹回归**：[`WindowsRansomIntegrationTest`](../server/alinksec-bootstrap/src/test/java/com/alinksec/bootstrap/WindowsRansomIntegrationTest.java) 验证 `linux_writer_evidence` 已归因、同 PID 不同启动时间复用及多写入者告警均独立留存。
