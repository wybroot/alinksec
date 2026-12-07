package com.alinksec.gateway.channel;

import com.alinksec.service.command.CommandService;
import com.alinksec.service.config.AlinkSecProperties;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * 统一指令调度与公平派发轮询（单实例与集群共用）：
 * 从 SQL 待推指令中按批次到期时间（not_before_ms）、优先级与跨主机速率上限逐轮派发，
 * 避免连接重连积压与大批量任务挤占实时安全指令（BKL-027）。
 */
@Component
public class ClusterCommandDelivery {
    private final ConnectionRegistry registry;
    private final CommandService commands;
    private final AlinkSecProperties properties;
    private int cursor;

    public ClusterCommandDelivery(ConnectionRegistry registry, CommandService commands) {
        this(registry, commands, new AlinkSecProperties());
    }

    @Autowired
    public ClusterCommandDelivery(ConnectionRegistry registry, CommandService commands, AlinkSecProperties properties) {
        this.registry = registry;
        this.commands = commands;
        this.properties = properties == null ? new AlinkSecProperties() : properties;
    }

    @Scheduled(fixedDelayString = "${alinksec.command-dispatch.poll-interval-ms:500}",
            initialDelay = 1000, scheduler = "clusterScheduler")
    public void deliver() {
        var agents = registry.localAgentIds();
        if (agents.isEmpty()) return;
        var cfg = properties.getCommandDispatch();
        int maxAgents = Math.min(256, Math.min(cfg.getMaxAgentsPerTick(), agents.size()));
        var batch = new ArrayList<String>(maxAgents);
        for (int i = 0; i < maxAgents; i++) {
            batch.add(agents.get(Math.floorMod(cursor++, agents.size())));
        }
        int maxPerAgent = cfg.getMaxPerAgentPerTick();
        List<String> targetAgents = commands.hasBulkRateBudget()
                ? commands.duePendingAgents(batch)
                : commands.dueCriticalPendingAgents(batch);
        for (String agent : targetAgents) {
            try {
                commands.deliverPending(agent, maxPerAgent);
            } catch (RuntimeException failure) {
                /* Pending facts remain durable for the next bounded pass. */
            }
        }
    }
}
