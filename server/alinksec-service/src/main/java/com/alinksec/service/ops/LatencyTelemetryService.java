package com.alinksec.service.ops;

import com.alinksec.common.util.JsonUtils;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 端到端实测时延观测服务（BKL-043）。
 * 显式区分每类指标的起止点、在线采样窗口与被排除的离线补传/时钟偏移样本，
 * 样本不足时返回 null 与 insufficient_samples，绝不伪造延迟数值。
 */
@Service
public class LatencyTelemetryService {

    static final int WINDOW_CAPACITY = 256;
    static final int MAX_PENDING_COMMANDS = 4096;
    static final long COMMAND_LIVE_MAX_MS = 60_000L;
    static final long ALERT_LIVE_MAX_MS = 300_000L;
    static final long DECOY_LIVE_MAX_MS = 60_000L;

    private final Clock clock;
    private final ConcurrentHashMap<String, Long> dispatchedNanos = new ConcurrentHashMap<>();
    private final RingMetric commandDispatchToAck = new RingMetric(
            "command_dispatch_to_ack",
            "指令下发→Agent回执",
            "起点：服务端向在线通道发出指令；终点：Agent 首条/终态 ACK 到达服务端。不含离线排队等待与 >60s 异常样本。",
            1000L,
            COMMAND_LIVE_MAX_MS
    );
    private final RingMetric alertEventToIngest = new RingMetric(
            "alert_event_to_ingest",
            "安全事件产生→平台入库",
            "起点：Agent 事件 event_ts；终点：服务端 t_alert 事务写入完成。排除离线补传(>300s)与跨主机时钟倒挂(<0ms)样本。",
            5000L,
            ALERT_LIVE_MAX_MS
    );
    private final RingMetric decoyLocalResponse = new RingMetric(
            "decoy_local_response",
            "勒索诱饵触碰→本机响应",
            "起点：Agent 诱饵触碰时间；终点：Agent 本机响应完成时间（来自事件 detail.response_latency_ms）。",
            3000L,
            DECOY_LIVE_MAX_MS
    );

    public LatencyTelemetryService() {
        this(Clock.systemUTC());
    }

    public LatencyTelemetryService(Clock clock) {
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    public void recordCommandDispatched(String cmdId) {
        if (cmdId == null || cmdId.isBlank()) {
            return;
        }
        if (dispatchedNanos.size() >= MAX_PENDING_COMMANDS) {
            pruneStaleDispatches(System.nanoTime());
        }
        dispatchedNanos.putIfAbsent(cmdId, System.nanoTime());
    }

    public void recordCommandAcked(String cmdId) {
        if (cmdId == null || cmdId.isBlank()) {
            return;
        }
        Long startNs = dispatchedNanos.remove(cmdId);
        if (startNs == null) {
            return;
        }
        long elapsedMs = Math.max(0L, (System.nanoTime() - startNs) / 1_000_000L);
        commandDispatchToAck.record(elapsedMs);
    }

    public void recordCommandLatencyMs(long elapsedMs) {
        commandDispatchToAck.record(elapsedMs);
    }

    public void recordSecurityEvent(String eventType, long eventTsMs, String detailJson) {
        if ("platform_health".equals(eventType)) {
            return;
        }
        if (eventTsMs > 0L) {
            long deltaMs = clock.millis() - eventTsMs;
            alertEventToIngest.record(deltaMs);
        }
        if (("decoy_tamper".equals(eventType) || "ransom_behavior".equals(eventType))
                && detailJson != null && !detailJson.isBlank()) {
            try {
                var node = JsonUtils.read(detailJson);
                if (node != null && node.has("response_latency_ms") && node.get("response_latency_ms").isNumber()) {
                    decoyLocalResponse.record(node.get("response_latency_ms").asLong());
                }
            } catch (RuntimeException ignored) {
                // Keep telemetry strictly non-intrusive.
            }
        }
    }

    public List<Map<String, Object>> snapshot() {
        List<Map<String, Object>> items = new ArrayList<>(3);
        items.add(commandDispatchToAck.snapshot());
        items.add(alertEventToIngest.snapshot());
        items.add(decoyLocalResponse.snapshot());
        return items;
    }

    private void pruneStaleDispatches(long nowNs) {
        long cutoffNs = COMMAND_LIVE_MAX_MS * 2L * 1_000_000L;
        dispatchedNanos.entrySet().removeIf(e -> (nowNs - e.getValue()) > cutoffNs);
        if (dispatchedNanos.size() >= MAX_PENDING_COMMANDS) {
            dispatchedNanos.clear();
        }
    }

    static final class RingMetric {
        private final String key;
        private final String title;
        private final String boundary;
        private final long targetReferenceMs;
        private final long maxLiveMs;
        private final long[] ring = new long[WINDOW_CAPACITY];
        private int cursor = 0;
        private int filled = 0;
        private long totalSamples = 0L;
        private final AtomicLong excludedSamples = new AtomicLong(0L);

        RingMetric(String key, String title, String boundary, long targetReferenceMs, long maxLiveMs) {
            this.key = key;
            this.title = title;
            this.boundary = boundary;
            this.targetReferenceMs = targetReferenceMs;
            this.maxLiveMs = maxLiveMs;
        }

        void record(long elapsedMs) {
            if (elapsedMs < 0L || elapsedMs > maxLiveMs) {
                excludedSamples.incrementAndGet();
                return;
            }
            synchronized (this) {
                ring[cursor] = elapsedMs;
                cursor = (cursor + 1) % WINDOW_CAPACITY;
                if (filled < WINDOW_CAPACITY) {
                    filled++;
                }
                totalSamples++;
            }
        }

        Map<String, Object> snapshot() {
            long[] copy;
            long total;
            synchronized (this) {
                copy = Arrays.copyOf(ring, filled);
                total = totalSamples;
            }
            Arrays.sort(copy);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("key", key);
            out.put("title", title);
            out.put("boundary", boundary);
            out.put("targetReferenceMs", targetReferenceMs);
            out.put("sampleCount", total);
            out.put("windowSamples", copy.length);
            out.put("excludedSamples", excludedSamples.get());
            if (copy.length == 0) {
                out.put("p50Ms", null);
                out.put("p95Ms", null);
                out.put("p99Ms", null);
                out.put("maxMs", null);
                out.put("status", "insufficient_samples");
            } else {
                long p50 = percentile(copy, 0.50);
                long p95 = percentile(copy, 0.95);
                long p99 = percentile(copy, 0.99);
                long max = copy[copy.length - 1];
                out.put("p50Ms", p50);
                out.put("p95Ms", p95);
                out.put("p99Ms", p99);
                out.put("maxMs", max);
                out.put("status", p95 <= targetReferenceMs ? "within_target" : "above_target");
            }
            return out;
        }

        private static long percentile(long[] sorted, double p) {
            int idx = (int) Math.ceil(p * sorted.length) - 1;
            if (idx < 0) idx = 0;
            if (idx >= sorted.length) idx = sorted.length - 1;
            return sorted[idx];
        }
    }
}
