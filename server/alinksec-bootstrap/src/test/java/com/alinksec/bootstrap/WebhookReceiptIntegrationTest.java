package com.alinksec.bootstrap;

import com.alinksec.gateway.AuditFilter;
import com.alinksec.gateway.rest.NotifyChannelController;
import com.alinksec.gateway.rest.NotifyDeliveryController;
import com.alinksec.gateway.rest.RestAuditResponseAdvice;
import com.alinksec.gateway.rest.RestExceptionHandler;
import com.alinksec.service.audit.AuditEntry;
import com.alinksec.service.audit.AuditService;
import com.alinksec.service.notify.NotifyChannelService;
import com.alinksec.service.notify.NotifyService;
import com.alinksec.service.notify.WebhookReceiptVerifier;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.startsWith;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Webhook 业务回执校验、限流退避、最终耗尽可见性与手动重试/测试发送集成测试（BKL-037 + REV-016）。
 */
class WebhookReceiptIntegrationTest {

    @TempDir
    Path root;

    HikariDataSource pool;
    JdbcTemplate jdbc;
    DataSourceTransactionManager txManager;
    AuditService auditService;
    NotifyChannelService channelService;
    NotifyService notifyService;
    MockMvc mockMvc;

    final AtomicBoolean failAuditInsert = new AtomicBoolean(false);
    final AtomicBoolean failTestReceiptPersist = new AtomicBoolean(false);
    final ObjectMapper mapper = new ObjectMapper();

    String agentId;
    final List<String> alertNos = new ArrayList<>();
    final List<Long> channelIds = new ArrayList<>();

    @BeforeEach
    void setup() throws Exception {
        boolean pg = "postgres".equals(System.getProperty("alinksec.integration.database"));
        var cfg = new HikariConfig();
        cfg.setJdbcUrl(pg ? System.getenv("ALINKSEC_INTEGRATION_PG_URL") : "jdbc:sqlite:" + root.resolve("webhook-receipt.db"));
        if (pg) {
            cfg.setUsername(System.getenv("ALINKSEC_INTEGRATION_PG_USER"));
            cfg.setPassword(System.getenv("ALINKSEC_INTEGRATION_PG_PASSWORD"));
        } else {
            cfg.addDataSourceProperty("transaction_mode", "IMMEDIATE");
            cfg.addDataSourceProperty("busy_timeout", 10000);
            cfg.addDataSourceProperty("foreign_keys", true);
        }
        cfg.setMaximumPoolSize(2);
        cfg.setMinimumIdle(1);
        pool = new HikariDataSource(cfg);
        if (!pg) {
            new SqliteDatabaseConfiguration.SqliteMigrationBeanPostProcessor()
                    .postProcessAfterInitialization(pool, "dataSource");
        }
        jdbc = new JdbcTemplate(pool);
        txManager = new DataSourceTransactionManager(pool);
        JdbcTemplate auditJdbc = new JdbcTemplate(pool) {
            @Override
            public int update(String sql, Object... args) {
                if (failAuditInsert.get() && sql != null && sql.contains("INSERT INTO t_audit_log")) {
                    return super.update("INSERT INTO t_audit_log (method, path, status) VALUES (NULL, NULL, NULL)");
                }
                return super.update(sql, args);
            }
        };
        auditService = new AuditService(auditJdbc);
        auditService.setTransactionManager(txManager);

        channelService = new NotifyChannelService(jdbc);
        notifyService = new NotifyService(jdbc) {
            @Override
            protected void persistTestReceipt(TestDeliveryIntent intent, WebhookReceiptVerifier.ReceiptResult result,
                                              String deliveryStatus) {
                if (failTestReceiptPersist.get()) {
                    throw new DataAccessResourceFailureException("simulated receipt persist failure");
                }
                super.persistTestReceipt(intent, result, deliveryStatus);
            }
        };

        var channelController = new NotifyChannelController(channelService);
        channelController.setAuditService(auditService);
        channelController.setNotifyService(notifyService);
        var deliveryController = new NotifyDeliveryController(notifyService);
        deliveryController.setAuditService(auditService);
        mockMvc = MockMvcBuilders.standaloneSetup(channelController, deliveryController)
                .setControllerAdvice(new RestExceptionHandler(), new RestAuditResponseAdvice())
                .addFilters(new AuditFilter(auditService))
                .build();

        agentId = "bkl037-" + UUID.randomUUID().toString().substring(0, 8);
        jdbc.update("INSERT INTO t_agent(agent_id, hostname, ip, os_type, status) VALUES(?, ?, '192.0.2.37', 1, 1)",
                agentId, agentId);
    }

    @AfterEach
    void cleanup() {
        failAuditInsert.set(false);
        failTestReceiptPersist.set(false);
        if (jdbc != null) {
            for (Long chId : channelIds) {
                jdbc.update("DELETE FROM t_audit_log WHERE action = 'notify_delivery_retry' AND target_id IN (SELECT CAST(id AS VARCHAR(64)) FROM t_alert_notify_delivery WHERE channel_id = ?)", chId);
            }
            for (String alertNo : alertNos) {
                jdbc.update("DELETE FROM t_alert_notify_delivery WHERE alert_no = ?", alertNo);
                jdbc.update("DELETE FROM t_alert WHERE alert_no = ?", alertNo);
            }
            for (Long chId : channelIds) {
                jdbc.update("DELETE FROM t_audit_log WHERE target_id = ? AND target_type = 'notify_channel'", String.valueOf(chId));
                jdbc.update("DELETE FROM t_alert_notify_delivery WHERE channel_id = ?", chId);
                jdbc.update("DELETE FROM t_notify_channel WHERE id = ?", chId);
            }
            jdbc.update("DELETE FROM t_agent WHERE agent_id = ?", agentId);
        }
        if (pool != null) {
            pool.close();
        }
    }

    private String insertAlert(String tag) {
        String alertNo = "BKL037-" + tag + "-" + UUID.randomUUID().toString().substring(0, 8);
        jdbc.update("""
                INSERT INTO t_alert(alert_no, agent_id, event_type, severity, title, detail)
                VALUES(?, ?, 'fixture', 4, ?, '{}')
                """, alertNo, agentId, "Alert " + tag);
        alertNos.add(alertNo);
        return alertNo;
    }

    @Test
    void provider2xxRejectionStaysUndeliveredUntilAcceptedAndRateLimitRespectsRetryAfter() throws Exception {
        var httpStatus = new AtomicInteger(200);
        var bodyRef = new AtomicReference<>("{\"errcode\":310000,\"errmsg\":\"invalid sign token=abc123\"}");
        var retryAfterRef = new AtomicReference<String>(null);
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/dingtalk", exchange -> {
            exchange.getRequestBody().readAllBytes();
            if (retryAfterRef.get() != null) {
                exchange.getResponseHeaders().set("Retry-After", retryAfterRef.get());
            }
            byte[] resp = bodyRef.get().getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(httpStatus.get(), resp.length);
            exchange.getResponseBody().write(resp);
            exchange.close();
        });
        server.start();
        try {
            var ch = channelService.create(Map.of(
                    "name", "dt-" + agentId,
                    "provider", "dingtalk",
                    "webhookUrl", "http://127.0.0.1:" + server.getAddress().getPort() + "/dingtalk",
                    "minSeverity", 3,
                    "enabled", true));
            long chId = ((Number) ch.get("id")).longValue();
            channelIds.add(chId);

            String alertNo = insertAlert("dt");
            notifyService.onAlert(alertNo);

            var row1 = jdbc.queryForMap("SELECT * FROM t_alert_notify_delivery WHERE alert_no = ? AND channel_id = ?", alertNo, chId);
            assertNull(row1.get("delivered_at"), "2xx with errcode!=0 must NOT mark delivered");
            assertEquals("retrying", row1.get("delivery_status"));
            assertEquals(200, ((Number) row1.get("http_status")).intValue());
            assertEquals("310000", row1.get("receipt_code"));
            assertFalse(String.valueOf(row1.get("receipt_excerpt")).contains("abc123"));

            // Next attempt hits HTTP 429 with Retry-After: 7
            httpStatus.set(429);
            bodyRef.set("{\"errcode\":130101,\"errmsg\":\"rate limited\"}");
            retryAfterRef.set("7");
            jdbc.update("UPDATE t_alert_notify_delivery SET next_attempt_at = 0 WHERE alert_no = ? AND channel_id = ?", alertNo, chId);
            long before429 = System.currentTimeMillis();
            notifyService.onAlert(alertNo);

            var row2 = jdbc.queryForMap("SELECT * FROM t_alert_notify_delivery WHERE alert_no = ? AND channel_id = ?", alertNo, chId);
            assertNull(row2.get("delivered_at"));
            assertEquals("rate_limited", row2.get("delivery_status"));
            assertEquals(429, ((Number) row2.get("http_status")).intValue());
            assertTrue(((Number) row2.get("next_attempt_at")).longValue() >= before429 + 6_500L);

            // Final attempt succeeds with errcode=0
            httpStatus.set(200);
            bodyRef.set("{\"errcode\":0,\"errmsg\":\"ok\"}");
            retryAfterRef.set(null);
            jdbc.update("UPDATE t_alert_notify_delivery SET next_attempt_at = 0 WHERE alert_no = ? AND channel_id = ?", alertNo, chId);
            notifyService.onAlert(alertNo);

            var row3 = jdbc.queryForMap("SELECT * FROM t_alert_notify_delivery WHERE alert_no = ? AND channel_id = ?", alertNo, chId);
            assertNotNull(row3.get("delivered_at"));
            assertEquals("delivered", row3.get("delivery_status"));
            assertEquals("0", row3.get("receipt_code"));
            assertEquals(3, ((Number) row3.get("attempts")).intValue());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void exhaustedDeliveryAppearsInQueriesAndManualRetryPreservesIdempotencyKey() throws Exception {
        var httpStatus = new AtomicInteger(200);
        var bodyRef = new AtomicReference<>("{\"code\":19001,\"msg\":\"rejected\"}");
        var keys = new CopyOnWriteArrayList<String>();
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/feishu", exchange -> {
            exchange.getRequestBody().readAllBytes();
            keys.add(exchange.getRequestHeaders().getFirst("Idempotency-Key"));
            byte[] resp = bodyRef.get().getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(httpStatus.get(), resp.length);
            exchange.getResponseBody().write(resp);
            exchange.close();
        });
        server.start();
        try {
            var ch = channelService.create(Map.of(
                    "name", "fs-" + agentId,
                    "provider", "feishu",
                    "webhookUrl", "http://127.0.0.1:" + server.getAddress().getPort() + "/feishu",
                    "minSeverity", 3,
                    "enabled", true));
            long chId = ((Number) ch.get("id")).longValue();
            channelIds.add(chId);

            String alertNo = insertAlert("exhausted");
            for (int i = 0; i < 5; i++) {
                jdbc.update("UPDATE t_alert_notify_delivery SET next_attempt_at = 0 WHERE alert_no = ?", alertNo);
                notifyService.onAlert(alertNo);
            }

            long deliveryId = jdbc.queryForObject(
                    "SELECT id FROM t_alert_notify_delivery WHERE alert_no = ? AND channel_id = ?",
                    Long.class, alertNo, chId);

            mockMvc.perform(get("/api/notify/deliveries").param("channelId", String.valueOf(chId)).param("status", "exhausted").param("page", "-1").param("size", "200"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.code", is(0)))
                    .andExpect(jsonPath("$.data.total", is(1)))
                    .andExpect(jsonPath("$.data.list", hasSize(1)))
                    .andExpect(jsonPath("$.data.list[0].delivery_status", is("exhausted")))
                    .andExpect(jsonPath("$.data.list[0].attempts", is(5)))
                    .andExpect(jsonPath("$.data.list[0].receipt_code", is("19001")));

            // Channel list exposes exhausted_count
            mockMvc.perform(get("/api/notify/channels"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data[0].exhausted_count", is(1)));

            // Manual test requires recipientConfirmed=true
            mockMvc.perform(post("/api/notify/channels/{id}/test", chId)
                            .contentType("application/json")
                            .content("{}"))
                    .andExpect(status().isBadRequest());

            // Recover provider and confirm test + manual retry
            bodyRef.set("{\"code\":0,\"msg\":\"ok\"}");
            mockMvc.perform(post("/api/notify/channels/{id}/test", chId)
                            .requestAttr("uid", 1L)
                            .requestAttr("username", "admin")
                            .contentType("application/json")
                            .content("{\"recipientConfirmed\":true,\"recipient\":\"ops-oncall\"}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.accepted", is(true)))
                    .andExpect(jsonPath("$.data.provider", is("feishu")))
                    .andExpect(jsonPath("$.data.receiptCode", is("0")))
                    .andExpect(jsonPath("$.data.testId", startsWith("TEST-")));

            mockMvc.perform(post("/api/notify/deliveries/{id}/retry", deliveryId)
                            .requestAttr("uid", 1L)
                            .requestAttr("username", "admin"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.delivery_status", is("delivered")))
                    .andExpect(jsonPath("$.data.receipt_code", is("0")));

            // All alert delivery attempts share 1 Idempotency-Key (excluding the separate TEST- send)
            var alertKeys = keys.stream().filter(k -> k != null && !k.startsWith("TEST-") && !k.startsWith("test-")).toList();
            assertEquals(6, alertKeys.size());
            assertEquals(1, new HashSet<>(alertKeys).size());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void channelTestAndRetryCommitCriticalAuditBeforeExternalDeliveryAndTrackTestReceipts() throws Exception {
        var httpStatus = new AtomicInteger(200);
        var bodyRef = new AtomicReference<>("{\"code\":0,\"msg\":\"ok\"}");
        var receivedKeys = new CopyOnWriteArrayList<String>();
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/rev016", exchange -> {
            exchange.getRequestBody().readAllBytes();
            receivedKeys.add(exchange.getRequestHeaders().getFirst("Idempotency-Key"));
            byte[] resp = bodyRef.get().getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(httpStatus.get(), resp.length);
            exchange.getResponseBody().write(resp);
            exchange.close();
        });
        server.start();
        try {
            var ch = channelService.create(Map.of(
                    "name", "rev016-" + agentId,
                    "provider", "feishu",
                    "webhookUrl", "http://127.0.0.1:" + server.getAddress().getPort() + "/rev016",
                    "minSeverity", 3,
                    "enabled", true));
            long chId = ((Number) ch.get("id")).longValue();
            channelIds.add(chId);

            // 1. Unconfirmed recipient -> 400, zero external deliveries (400 rejection itself is audited with business_ok=false)
            mockMvc.perform(post("/api/notify/channels/{id}/test", chId)
                            .requestAttr("uid", 11L)
                            .requestAttr("username", "sec-admin")
                            .contentType("application/json")
                            .content("{\"recipient\":\"ops-team\"}"))
                    .andExpect(status().isBadRequest());
            assertEquals(0, receivedKeys.size());
            assertEquals(1, jdbc.queryForObject(
                    "SELECT count(*) FROM t_audit_log WHERE action = 'notify_channel_test' AND target_id = ? AND business_ok = FALSE AND status = 400",
                    Integer.class, String.valueOf(chId)));

            // 2. Critical audit write failure on channel test -> 500, zero external deliveries, zero DB intent rows, no new audit row
            failAuditInsert.set(true);
            mockMvc.perform(post("/api/notify/channels/{id}/test", chId)
                            .requestAttr("uid", 11L)
                            .requestAttr("username", "sec-admin")
                            .contentType("application/json")
                            .content("{\"recipientConfirmed\":true,\"recipient\":\"ops-team\"}"))
                    .andExpect(status().isInternalServerError())
                    .andExpect(jsonPath("$.msg", is("关键操作审计写入失败，操作已拒绝")));
            assertEquals(0, receivedKeys.size(), "Audit failure MUST prevent external webhook delivery");
            assertEquals(0, jdbc.queryForObject(
                    "SELECT count(*) FROM t_alert_notify_delivery WHERE channel_id = ? AND alert_no LIKE 'TEST-%'",
                    Integer.class, chId));
            assertEquals(0, jdbc.queryForObject(
                    "SELECT count(*) FROM t_audit_log WHERE action = 'notify_channel_test' AND target_id = ? AND business_ok = TRUE",
                    Integer.class, String.valueOf(chId)));

            // 3. Critical audit write failure on manual alert delivery retry -> 500, zero external deliveries, state rolled back
            String alertNo = insertAlert("rev016-retry");
            jdbc.update("""
                    INSERT INTO t_alert_notify_delivery (alert_no, channel_id, attempts, delivery_status, last_error)
                    VALUES (?, ?, 5, 'exhausted', 'prior_failure')
                    """, alertNo, chId);
            long alertDeliveryId = jdbc.queryForObject(
                    "SELECT id FROM t_alert_notify_delivery WHERE alert_no = ? AND channel_id = ?",
                    Long.class, alertNo, chId);
            mockMvc.perform(post("/api/notify/deliveries/{id}/retry", alertDeliveryId)
                            .requestAttr("uid", 11L)
                            .requestAttr("username", "sec-admin"))
                    .andExpect(status().isInternalServerError())
                    .andExpect(jsonPath("$.msg", is("关键操作审计写入失败，操作已拒绝")));
            assertEquals(0, receivedKeys.size(), "Audit failure on retry MUST prevent external webhook delivery");
            var unchangedRow = jdbc.queryForMap("SELECT attempts, delivery_status FROM t_alert_notify_delivery WHERE id = ?", alertDeliveryId);
            assertEquals(5, ((Number) unchangedRow.get("attempts")).intValue());
            assertEquals("exhausted", unchangedRow.get("delivery_status"));

            // 4. Audit succeeds + receiver accepts -> returns testId, queryable by testId with operator & channel
            failAuditInsert.set(false);
            String okBody = mockMvc.perform(post("/api/notify/channels/{id}/test", chId)
                            .requestAttr("uid", 11L)
                            .requestAttr("username", "sec-admin")
                            .contentType("application/json")
                            .content("{\"recipientConfirmed\":true,\"recipient\":\"ops-team\"}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.accepted", is(true)))
                    .andExpect(jsonPath("$.data.deliveryStatus", is("delivered")))
                    .andExpect(jsonPath("$.data.receiptPersisted", is(true)))
                    .andExpect(jsonPath("$.data.verificationRequired", is(false)))
                    .andExpect(jsonPath("$.data.operator", is("sec-admin")))
                    .andExpect(jsonPath("$.data.receiptCode", is("0")))
                    .andExpect(jsonPath("$.data.testId", startsWith("TEST-")))
                    .andReturn().getResponse().getContentAsString();
            var okData = mapper.readTree(okBody).path("data");
            String okTestId = okData.path("testId").asText();
            long okDeliveryId = okData.path("deliveryId").asLong();
            assertEquals(1, receivedKeys.size());
            assertEquals(okTestId, receivedKeys.get(0));

            mockMvc.perform(get("/api/notify/deliveries/test/{testId}", okTestId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.test_id", is(okTestId)))
                    .andExpect(jsonPath("$.data.delivery_kind", is("test")))
                    .andExpect(jsonPath("$.data.operator", is("sec-admin")))
                    .andExpect(jsonPath("$.data.channel_name", is("rev016-" + agentId)))
                    .andExpect(jsonPath("$.data.delivery_status", is("delivered")))
                    .andExpect(jsonPath("$.data.http_status", is(200)))
                    .andExpect(jsonPath("$.data.receipt_code", is("0")));

            mockMvc.perform(get("/api/notify/deliveries").param("testId", okTestId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.total", is(1)))
                    .andExpect(jsonPath("$.data.list[0].test_id", is(okTestId)))
                    .andExpect(jsonPath("$.data.list[0].operator", is("sec-admin")))
                    .andExpect(jsonPath("$.data.list[0].delivery_status", is("delivered")));

            // Channel alert stats exclude TEST- records
            mockMvc.perform(get("/api/notify/channels"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data[0].delivered_count", is(0)))
                    .andExpect(jsonPath("$.data[0].exhausted_count", is(1)));

            // Test records cannot be retried via alert retry endpoint
            mockMvc.perform(post("/api/notify/deliveries/{id}/retry", okDeliveryId)
                            .requestAttr("uid", 11L)
                            .requestAttr("username", "sec-admin"))
                    .andExpect(status().isBadRequest());

            // 5. Audit succeeds + provider 2xx business rejection -> tracked as rejected by testId
            bodyRef.set("{\"code\":19001,\"msg\":\"invalid signature\"}");
            String rejBody = mockMvc.perform(post("/api/notify/channels/{id}/test", chId)
                            .requestAttr("uid", 11L)
                            .requestAttr("username", "sec-admin")
                            .contentType("application/json")
                            .content("{\"recipientConfirmed\":true,\"recipient\":\"ops-team\"}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.accepted", is(false)))
                    .andExpect(jsonPath("$.data.deliveryStatus", is("rejected")))
                    .andExpect(jsonPath("$.data.receiptCode", is("19001")))
                    .andExpect(jsonPath("$.data.receiptPersisted", is(true)))
                    .andReturn().getResponse().getContentAsString();
            String rejTestId = mapper.readTree(rejBody).path("data").path("testId").asText();
            assertEquals(2, receivedKeys.size());
            assertEquals(rejTestId, receivedKeys.get(1));

            mockMvc.perform(get("/api/notify/deliveries/test/{testId}", rejTestId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.delivery_status", is("rejected")))
                    .andExpect(jsonPath("$.data.operator", is("sec-admin")))
                    .andExpect(jsonPath("$.data.receipt_code", is("19001")));

            // 6. Audit succeeds + receipt persistence fails -> stays pending_verification for operator verification
            bodyRef.set("{\"code\":0,\"msg\":\"ok\"}");
            failTestReceiptPersist.set(true);
            String pendingBody = mockMvc.perform(post("/api/notify/channels/{id}/test", chId)
                            .requestAttr("uid", 11L)
                            .requestAttr("username", "sec-admin")
                            .contentType("application/json")
                            .content("{\"recipientConfirmed\":true,\"recipient\":\"ops-team\"}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.accepted", is(false)))
                    .andExpect(jsonPath("$.data.observedAccepted", is(true)))
                    .andExpect(jsonPath("$.data.deliveryStatus", is("pending_verification")))
                    .andExpect(jsonPath("$.data.receiptPersisted", is(false)))
                    .andExpect(jsonPath("$.data.verificationRequired", is(true)))
                    .andExpect(jsonPath("$.data.error", is("receipt_persistence_failed")))
                    .andReturn().getResponse().getContentAsString();
            String pendingTestId = mapper.readTree(pendingBody).path("data").path("testId").asText();
            assertEquals(3, receivedKeys.size());
            assertEquals(pendingTestId, receivedKeys.get(2));

            mockMvc.perform(get("/api/notify/deliveries/test/{testId}", pendingTestId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.test_id", is(pendingTestId)))
                    .andExpect(jsonPath("$.data.operator", is("sec-admin")))
                    .andExpect(jsonPath("$.data.channel_name", is("rev016-" + agentId)))
                    .andExpect(jsonPath("$.data.delivery_status", is("pending_verification")));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void manualRetryOnlySendsTheAuditedDeliveryAndNeverTakesOverALiveClaim() throws Exception {
        var paths = new CopyOnWriteArrayList<String>();
        var committed = new CopyOnWriteArrayList<String>();
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            exchange.getRequestBody().readAllBytes();
            paths.add(exchange.getRequestURI().getPath());
            committed.addAll(jdbc.queryForList("""
                    SELECT target_id FROM t_audit_log WHERE action='notify_delivery_retry'
                    AND business_ok=TRUE AND username=?
                    """, String.class, agentId));
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
        });
        server.start();
        try {
            String alert = insertAlert("manual");
            for (String path : List.of("/selected", "/other")) {
                var channel = channelService.create(Map.of("name", agentId + path,
                        "webhookUrl", "http://127.0.0.1:" + server.getAddress().getPort() + path));
                channelIds.add(((Number) channel.get("id")).longValue());
            }
            notifyService.enqueue(alert, 4);
            long selected = jdbc.queryForObject("SELECT id FROM t_alert_notify_delivery WHERE alert_no=? AND channel_id=?",
                    Long.class, alert, channelIds.getFirst());
            long lease = System.currentTimeMillis() + 30_000;
            jdbc.update("UPDATE t_alert_notify_delivery SET attempts=2, claim_token='active', lease_until=? WHERE id=?", lease, selected);
            String query = "SELECT attempts,claim_token,lease_until,delivery_status FROM t_alert_notify_delivery WHERE id=?";
            var before = jdbc.queryForMap(query, selected);
            var busy = mockMvc.perform(post("/api/notify/deliveries/{id}/retry", selected)
                    .requestAttr("uid", 11L).requestAttr("username", agentId)).andReturn();
            assertAll(
                    () -> assertEquals(400, busy.getResponse().getStatus()),
                    () -> assertEquals(before, jdbc.queryForMap(query, selected)),
                    () -> assertEquals(List.of(), paths));
            jdbc.update("UPDATE t_alert_notify_delivery SET lease_until=0 WHERE id=?", selected);
            mockMvc.perform(post("/api/notify/deliveries/{id}/retry", selected)
                            .requestAttr("uid", 11L).requestAttr("username", agentId))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.delivery_status", is("delivered")));
            assertEquals(List.of("/selected"), paths);
            assertEquals(List.of(String.valueOf(selected)), committed);
            assertEquals(0, jdbc.queryForObject("SELECT attempts FROM t_alert_notify_delivery WHERE alert_no=? AND channel_id=?",
                    Integer.class, alert, channelIds.getLast()));
            notifyService.onAlert(alert);
            assertEquals(List.of("/selected", "/other"), paths);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void missingOrInvalidTestReceiptRequiresVerificationByOriginalTestId() throws Exception {
        var keys = new CopyOnWriteArrayList<String>();
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            exchange.getRequestBody().readAllBytes();
            keys.add(exchange.getRequestHeaders().getFirst("Idempotency-Key"));
            if (keys.size() == 2) {
                exchange.sendResponseHeaders(200, -1);
            }
            exchange.close();
        });
        server.start();
        try {
            var channel = channelService.create(Map.of("name", agentId, "provider", "feishu",
                    "webhookUrl", "http://127.0.0.1:" + server.getAddress().getPort() + "/"));
            long id = ((Number) channel.get("id")).longValue();
            channelIds.add(id);
            for (String code : List.of("WEBHOOK_UNAVAILABLE", "INVALID_RECEIPT")) {
                var response = mockMvc.perform(post("/api/notify/channels/{id}/test", id)
                                .requestAttr("uid", 11L).requestAttr("username", agentId)
                                .contentType("application/json").content("{\"recipientConfirmed\":true}"))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.data.receiptCode", is(code)))
                        .andExpect(jsonPath("$.data.accepted", is(false)))
                        .andExpect(jsonPath("$.data.verificationRequired", is(true)))
                        .andExpect(jsonPath("$.data.deliveryStatus", is("pending_verification")))
                        .andReturn();
                String testId = mapper.readTree(response.getResponse().getContentAsByteArray()).path("data").path("testId").asText();
                assertEquals(keys.getLast(), testId);
                mockMvc.perform(get("/api/notify/deliveries").param("testId", testId))
                        .andExpect(jsonPath("$.data.total", is(1)))
                        .andExpect(jsonPath("$.data.list[0].operator", is(agentId)))
                        .andExpect(jsonPath("$.data.list[0].delivery_status", is("pending_verification")));
            }
            assertEquals(0, jdbc.queryForObject("""
                    SELECT count(*) FROM t_audit_log WHERE action='notify_channel_test' AND target_id=?
                    AND detail_summary LIKE '%recipient=%'
                    """, Integer.class, String.valueOf(id)));
            assertEquals(2, keys.size());
        } finally {
            server.stop(0);
        }
    }
}
