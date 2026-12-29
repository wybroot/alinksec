package com.alinksec.service.metrics;

import com.alinksec.common.util.JsonUtils;
import com.alinksec.proto.MetricSample;
import com.alinksec.proto.RptMetricsBatch;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class HostResourcesTest {
    private final HostResources resources = new HostResources();
    private final long now = 1_000_000;

    private MetricSample.Builder metric(String name, long ts, double value) {
        return MetricSample.newBuilder().setName("alinksec_" + name).setTs(ts).setValue(value);
    }

    private void traffic(long ts, int rx, int tx) {
        resources.accept("a", RptMetricsBatch.newBuilder()
                .addSamples(metric("net_rx_bytes_total", ts, rx).putLabels("iface", "en0"))
                .addSamples(metric("net_tx_bytes_total", ts, tx).putLabels("iface", "en0"))
                .build(), now, now);
    }

    @Test void joinsCadencesAndIgnoresLatePacketsOrCounterReset() {
        resources.accept("a", RptMetricsBatch.newBuilder()
                .addSamples(metric("mem_total_bytes", now - 5000, 4096)).build(), now, now);
        traffic(now - 10000, 100, 100);
        traffic(now, 400, 0);
        traffic(now - 2000, 30, 50);
        var data = JsonUtils.read(JsonUtils.write(resources.snapshot("a", now, now)));
        assertEquals(4096, data.path("memoryTotal").asInt());
        var link = data.path("traffic").path("en0");
        assertEquals(30, link.path("rxRate").asInt());
        assertTrue(link.path("txRate").isNull());
        assertTrue(resources.snapshot("b", now, now).isEmpty());
        assertTrue(resources.snapshot("a", now, now + 121000).isEmpty());
    }

    @Test void acceptsClockOffsetButRejectsDelayedReportsAgainstTheNextHeartbeat() {
        long remote = now - 540_000;
        resources.accept("a", RptMetricsBatch.newBuilder()
                .addSamples(metric("mem_used_bytes", remote, 2048)).build(), remote, now);
        var snapshot = resources.snapshot("a", remote + 10000, now + 10000);
        assertEquals(now, snapshot.get("receivedAt"));
        assertEquals(remote, snapshot.get("sampledAt"));
        assertTrue(resources.snapshot("a", remote + 200000, now + 10000).isEmpty());
    }

    @Test void rejectsMalformedAndUnrecognizedFields() {
        var batch = RptMetricsBatch.newBuilder()
                .addSamples(metric("mem_used_bytes", now, Double.NaN))
                .addSamples(metric("mem_total_bytes", now, -4))
                .addSamples(metric("swap_used_bytes", now, 0).putLabels("agent_id","b"))
                .addSamples(metric("cpu_load1", now + 50000, 1))
                .addSamples(metric("cpu_load5", now - 150000, 1))
                .addSamples(metric("other", now, 999))
                .addSamples(metric("net_tx_bytes_total", now, 9).putLabels("iface", "x\n"));
        resources.accept("a", batch.build(), now, now);
        assertTrue(resources.snapshot("a", now, now).isEmpty());
        for (int i=0;i<36;i++) batch.addSamples(metric("net_tx_bytes_total", now, 9).putLabels("iface", "en"+i));
        resources.accept("a", batch.build(), now, now);
        var data = JsonUtils.read(JsonUtils.write(resources.snapshot("a", now, now)));
        assertTrue(data.path("truncated").asBoolean());
        assertEquals(32, data.path("traffic").size());
    }
}
