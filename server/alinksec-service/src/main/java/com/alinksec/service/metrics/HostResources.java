package com.alinksec.service.metrics;

import com.alinksec.common.util.JsonUtils;
import com.alinksec.proto.RptMetricsBatch;
import org.springframework.jdbc.core.JdbcTemplate;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;

/** Join the Agent's fast/slow samples in memory. Only an accepted heartbeat writes to SQL. */
public class HostResources {
    private static final int MAX_HOSTS = 4096;
    private final Map<String, State> states = new LinkedHashMap<>(16, .75f, true);
    private static final Map<String, String> SCALARS = Map.of(
            "alinksec_mem_used_bytes", "memoryUsed", "alinksec_swap_used_bytes", "swapUsed",
            "alinksec_cpu_load1", "load1", "alinksec_cpu_load5", "load5", "alinksec_cpu_load15", "load15");

    private static class Traffic {
        public Long rx, tx, rxRate, txRate;
    }

    private static class State {
        long fastAt, receivedAt, capacityAt, capacityReceivedAt, capacity;
        Map<String, Object> values = Map.of();
        Map<String, Traffic> traffic = Map.of();
    }

    private static Long rate(Long current, Long previous, long millis) {
        if (previous == null || current == null || current < previous || millis < 1000 || millis > 60_000) return null;
        return Math.round((current - previous) * (1000.0 / millis));
    }

    public void accept(String agentId, RptMetricsBatch batch, long reportedAt, long now) {
        if (agentId == null || agentId.isBlank() || agentId.length() > 64 || batch.getSamplesCount() > 4096) return;
        // Compare the Agent timestamps to each other. Its clock can differ from the server's.
        if (reportedAt <= 0 || reportedAt > 253402300799999L) return;
        long fastAt = 0, capacityAt = 0, capacity = 0;
        var values = new LinkedHashMap<String, Object>();
        var traffic = new TreeMap<String, Traffic>();
        for (var sample : batch.getSamplesList()) {
            long ts = sample.getTs();
            double value = sample.getValue();
            String key = sample.getName();
            if (ts <= 0 || ts < reportedAt - 120_000 || ts > reportedAt + 30_000 || !Double.isFinite(value) || value < 0
                    || value >= Long.MAX_VALUE || key.length() > 64) continue;
            if (sample.getLabelsCount() == 0) {
                if (key.equals("alinksec_mem_total_bytes") && value >= 1 && ts > capacityAt) {
                    capacityAt = ts;
                    capacity = (long) value;
                    continue;
                }
                String name = SCALARS.get(key);
                if (name == null || fastAt != 0 && fastAt != ts) continue;
                if (name.startsWith("load")) {
                    if (value > 1_000_000) continue;
                    values.put(name, value);
                } else {
                    values.put(name, (long) value);
                }
            } else {
                boolean rx = key.equals("alinksec_net_rx_bytes_total");
                if (!rx && !key.equals("alinksec_net_tx_bytes_total")) continue;
                if (sample.getLabelsCount() != 1 || fastAt != 0 && fastAt != ts) continue;
                String iface = sample.getLabelsOrDefault("iface", "");
                if (iface.length() > 128 || iface.isBlank() || iface.chars().anyMatch(Character::isISOControl)) continue;
                if (traffic.size() >= 32 && !traffic.containsKey(iface)) {
                    values.put("truncated", true);
                    continue;
                }
                var link = traffic.computeIfAbsent(iface, k -> new Traffic());
                if (rx) link.rx = (long) value;
                else link.tx = (long) value;
            }
            fastAt = ts;
        }
        if (fastAt == 0 && capacityAt == 0) return;
        synchronized (states) {
            var state = states.computeIfAbsent(agentId, k -> new State());
            if (states.size() > MAX_HOSTS) states.remove(states.keySet().iterator().next());
            if (capacityAt > state.capacityAt || capacityAt > 0 && state.capacityReceivedAt < now - 300_000) {
                state.capacityReceivedAt = now;
                state.capacityAt = capacityAt;
                state.capacity = capacity;
            }
            if (fastAt == 0 || fastAt <= state.fastAt && state.receivedAt >= now - 120_000) return;
            long elapsed = fastAt - state.fastAt;
            for (var entry : traffic.entrySet()) {
                var prev = state.traffic.get(entry.getKey());
                if (prev == null) continue;
                var link = entry.getValue();
                link.rxRate = rate(link.rx, prev.rx, elapsed);
                link.txRate = rate(link.tx, prev.tx, elapsed);
            }
            state.receivedAt = now;
            state.fastAt = fastAt;
            state.traffic = traffic;
            state.values = values;
        }
    }

    Map<String, Object> snapshot(String agentId, long heartbeatAt, long now) {
        synchronized (states) {
            State state = states.get(agentId);
            if (state == null || state.fastAt == 0 || state.receivedAt < now - 120_000) return Map.of();
            if (heartbeatAt <= 0 || heartbeatAt > 253402300799999L || state.fastAt < heartbeatAt - 120_000
                    || state.fastAt > heartbeatAt + 30_000) return Map.of();
            var snapshot = new LinkedHashMap<>(state.values);
            snapshot.put("sampledAt", state.fastAt);
            snapshot.put("receivedAt", state.receivedAt);
            snapshot.put("traffic", state.traffic);
            if (state.capacityReceivedAt >= now - 300_000 && state.capacityAt >= heartbeatAt - 300_000
                    && state.capacityAt <= heartbeatAt + 30_000 && state.capacity > 0) {
                snapshot.put("memoryTotal", state.capacity);
                snapshot.put("capacityAt", state.capacityAt);
            }
            return snapshot;
        }
    }

    public void persist(JdbcTemplate jdbc, String agentId, long heartbeatAt, long now) {
        var snapshot = snapshot(agentId, heartbeatAt, now);
        if (snapshot.isEmpty()) return;
        long ts = (long) snapshot.get("receivedAt");
        jdbc.update("""
                UPDATE t_agent SET resources_json=?, resources_at=?
                WHERE agent_id=? AND resources_at<?
                """, JsonUtils.write(snapshot), ts, agentId, ts);
    }
}
