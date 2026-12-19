package com.alinksec.service.protect;

import com.alinksec.proto.CmdProtectAction;
import com.alinksec.proto.Command;
import com.alinksec.service.command.CommandLifecycleListener;
import com.alinksec.service.config.DatabaseDialect;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import java.time.Instant;

/**
 * Enforces contract, deadline and latest-snapshot PID-reuse checks before delivering
 * or retrying a manual KILL_PROCESS command (REV-022).
 */
@Component
public class ProcessActionCommandGuard implements CommandLifecycleListener {

    private final JdbcTemplate jdbc;

    public ProcessActionCommandGuard(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public Command prepareDelivery(String agentId, Command command) {
        if (!command.hasProtectAction()) {
            return command;
        }
        CmdProtectAction pa = command.getProtectAction();
        if (pa.getAction() == CmdProtectAction.Action.BLOCK_IP || pa.getAction() == CmdProtectAction.Action.UNBLOCK_IP) {
            if (pa.getDispatchDeadlineUnixMs() > 0
                    && !Instant.now().isBefore(Instant.ofEpochMilli(pa.getDispatchDeadlineUnixMs()))) {
                throw new IllegalArgumentException("人工 IP 处置指令已超过排队有效期，停止派发和重推");
            }
            var hosts = jdbc.queryForList("SELECT status, deleted FROM t_agent WHERE agent_id = ?", agentId);
            if (hosts.size() != 1) {
                throw new IllegalArgumentException("目标主机不存在，停止派发");
            }
            int status = hosts.get(0).get("status") instanceof Number n ? n.intValue() : -1;
            boolean deleted = DatabaseDialect.readBoolean(hosts.get(0).get("deleted"));
            if (deleted || status == 4) {
                throw new IllegalArgumentException("目标主机已禁用或已删除，停止派发");
            }
            return command;
        }
        if (pa.getAction() != CmdProtectAction.Action.KILL_PROCESS) {
            return command;
        }
        if (pa.getProcessActionContract() != ProtectRuleService.PROCESS_ACTION_CONTRACT
                || pa.getDispatchDeadlineUnixMs() <= 0) {
            throw new IllegalArgumentException("旧版或缺少实例契约的进程终止指令已停止派发");
        }
        if (!Instant.now().isBefore(Instant.ofEpochMilli(pa.getDispatchDeadlineUnixMs()))) {
            throw new IllegalArgumentException("进程终止指令已超过排队有效期，停止派发和重推");
        }
        var hosts = jdbc.queryForList(
                "SELECT status, deleted, process_action_contract FROM t_agent WHERE agent_id = ?", agentId);
        if (hosts.size() != 1) {
            throw new IllegalArgumentException("目标主机不存在，停止派发");
        }
        var host = hosts.get(0);
        int status = host.get("status") instanceof Number n ? n.intValue() : -1;
        boolean deleted = DatabaseDialect.readBoolean(host.get("deleted"));
        int contract = host.get("process_action_contract") instanceof Number n ? n.intValue() : 0;
        if (deleted || status == 4 || contract != ProtectRuleService.PROCESS_ACTION_CONTRACT) {
            throw new IllegalArgumentException("目标主机已禁用或不支持进程实例核验契约 1，停止派发");
        }
        String target = pa.getTarget().trim();
        if (target.matches("[1-9][0-9]*")) {
            if (pa.getProcessCreateTimeMs() <= 0) {
                throw new IllegalArgumentException("进程终止指令缺少实例启动时间绑定，停止派发");
            }
            int pid = Integer.parseInt(target);
            var observed = jdbc.queryForList("""
                    SELECT create_time_ms, exe FROM t_asset_process
                    WHERE agent_id = ? AND pid = ? ORDER BY updated_at DESC LIMIT 1
                    """, agentId, pid);
            if (!observed.isEmpty()) {
                long snapshotCreateTime = observed.get(0).get("create_time_ms") instanceof Number n
                        ? n.longValue() : 0L;
                if (snapshotCreateTime > 0 && snapshotCreateTime != pa.getProcessCreateTimeMs()) {
                    throw new IllegalArgumentException("目标 PID 已被新进程实例复用，停止派发");
                }
            }
        }
        return command;
    }
}
