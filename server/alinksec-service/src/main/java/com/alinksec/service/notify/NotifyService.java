package com.alinksec.service.notify;

import com.alinksec.common.web.PageBounds;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Async;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * 告警通知（M4 + BKL-037）：
 * 按通道 provider 适配载荷并验证 HTTP 状态与业务回执；
 * 数据库令牌领取防止副本并发发送，最多尝试五次；远端确认丢失可再次投递相同 Idempotency-Key。
 */
@Service
public class NotifyService {

    private static final Logger log = LoggerFactory.getLogger(NotifyService.class);
    public static final String TEST_DELIVERY_PREFIX = "TEST-";
    private static final int MAX_RESPONSE_BYTES = 8192;
    private static final int MAX_ATTEMPTS = 5;
    private static final Set<String> DELIVERY_STATUSES = Set.of(
            "delivered", "retrying", "rate_limited", "exhausted", "pending_verification", "rejected");

    public record TestDeliveryIntent(long deliveryId, String testId, long channelId, String channelName,
                                     String provider, String webhookUrl, String recipientLabel) {}

    public record RetryDeliveryIntent(long deliveryId, String alertNo, String reservation) {}

    private final JdbcTemplate jdbc;
    @org.springframework.beans.factory.annotation.Autowired
    private com.alinksec.service.cluster.ClusterProperties clusterProperties;

    private long clock() {
        return clusterProperties != null && clusterProperties.isEnabled()
                ? com.alinksec.service.cluster.ClusterRuntime.databaseTime(jdbc)
                : System.currentTimeMillis();
    }

    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(3)).build();

    public NotifyService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /** Eligibility and payload come from the committed source-aware alert. */
    /** Called in the alert transaction, so a crash after commit retains delivery work. */
    public void enqueue(String alertNo, int severity) {
        jdbc.update("""
                INSERT INTO t_alert_notify_delivery (alert_no, channel_id)
                SELECT ?, id FROM t_notify_channel
                WHERE enabled = true AND type = 'webhook' AND min_severity <= ?
                  AND NOT EXISTS (
                      SELECT 1 FROM t_alert_notify_delivery WHERE alert_no = ?
                  )
                ON CONFLICT (alert_no, channel_id) DO NOTHING
                """, alertNo, severity, alertNo);
    }

    @Async("notificationExecutor")
    public void onAlert(String alertNo) {
        deliverAlert(alertNo, null);
    }

    private void deliverAlert(String alertNo, RetryDeliveryIntent retry) {
        var alerts = jdbc.queryForList("SELECT * FROM v_alert_severity WHERE alert_no=?", alertNo);
        if (alerts.isEmpty()) return;
        var alert = alerts.getFirst();
        if (("host_offline".equals(alert.get("event_type")) || "platform_health".equals(alert.get("event_type")))
                && ((Number) alert.get("status")).intValue() >= 2) return;
        int severity = ((Number) alert.get("severity_level")).intValue();
        if (retry == null) {
            enqueue(alertNo, severity);
        }

        Map<String, Object> details = new HashMap<>();
        details.put("alertNo", alertNo);
        details.put("agentId", alert.get("agent_id"));
        details.put("eventType", alert.get("event_type"));
        details.put("severity", alert.get("severity"));
        details.put("severityLevel", severity);
        details.put("severitySource", alert.get("severity_source"));
        details.put("severityLabel", com.alinksec.service.alert.AlertSeverity.label(alert));
        details.put("actionTaken", alert.get("action_taken") == null ? "" : alert.get("action_taken"));
        String title = "[ALinkSec 告警] " + alert.get("title");

        String channelQuery = """
                SELECT d.channel_id, c.name, c.provider, c.webhook_url
                FROM t_alert_notify_delivery d
                JOIN t_notify_channel c ON c.id = d.channel_id
                WHERE d.alert_no = ? AND d.delivered_at IS NULL AND c.enabled = true
                """;
        List<Map<String, Object>> channels = retry == null
                ? jdbc.queryForList(channelQuery, alertNo)
                : jdbc.queryForList(channelQuery + " AND d.id = ?", alertNo, retry.deliveryId());
        for (Map<String, Object> ch : channels) {
            long channelId = ((Number) ch.get("channel_id")).longValue();
            String provider = WebhookReceiptVerifier.normalizeProvider((String) ch.get("provider"));
            String claim = UUID.randomUUID().toString();
            long now = clock();
            // Only the audited caller can consume its reservation. The normal
            // scheduler can reclaim unfinished work after the lease expires.
            String claimSql = """
                    UPDATE t_alert_notify_delivery SET claim_token=?,lease_until=?,attempts=attempts+1,
                      attempted_at=CURRENT_TIMESTAMP
                    WHERE alert_no=? AND channel_id=? AND delivered_at IS NULL AND attempts<?
                      AND next_attempt_at<=?
                    """;
            int claimed = retry == null
                    ? jdbc.update(claimSql + " AND lease_until<=?",
                            claim, now + 30_000, alertNo, channelId, MAX_ATTEMPTS, now, now)
                    : jdbc.update(claimSql + " AND id=? AND claim_token=? AND lease_until>?",
                            claim, now + 30_000, alertNo, channelId, MAX_ATTEMPTS, now,
                            retry.deliveryId(), retry.reservation(), now);
            if (claimed != 1) {
                continue;
            }
            Integer attemptObj = jdbc.queryForObject(
                    "SELECT attempts FROM t_alert_notify_delivery WHERE alert_no=? AND channel_id=? AND claim_token=?",
                    Integer.class, alertNo, channelId, claim);
            int attempt = attemptObj == null ? 1 : attemptObj;
            String idempotency = UUID.nameUUIDFromBytes((alertNo + "\0" + channelId).getBytes(StandardCharsets.UTF_8)).toString();
            String payload = WebhookReceiptVerifier.buildPayload(provider, title, details);
            WebhookReceiptVerifier.ReceiptResult result = send(
                    (String) ch.get("webhook_url"), payload, (String) ch.get("name"), provider, idempotency);
            long backoffMs = result.rateLimited() && result.retryAfterMs() > 0
                    ? result.retryAfterMs()
                    : 60_000L * (1L << Math.min(Math.max(attempt - 1, 0), 3));
            String status = result.accepted()
                    ? "delivered"
                    : (attempt >= MAX_ATTEMPTS ? "exhausted" : (result.rateLimited() ? "rate_limited" : "retrying"));
            long nextAttempt = result.accepted() ? 0L : clock() + backoffMs;
            jdbc.update("""
                    UPDATE t_alert_notify_delivery
                    SET delivered_at=CASE WHEN ?=1 THEN CURRENT_TIMESTAMP ELSE delivered_at END,
                      delivery_status=?,http_status=?,receipt_code=?,receipt_excerpt=?,
                      last_error=?,lease_until=0,next_attempt_at=?
                    WHERE alert_no=? AND channel_id=? AND claim_token=? AND delivered_at IS NULL
                    """,
                    result.accepted() ? 1 : 0,
                    status,
                    result.httpStatus() > 0 ? result.httpStatus() : null,
                    result.receiptCode(),
                    result.receiptExcerpt(),
                    result.error(),
                    nextAttempt,
                    alertNo, channelId, claim);
        }
        markCompleteIfDelivered(alertNo);
    }

    /** 兜底重试：每 5 分钟重发未确认的高危告警（含首次通知失败的） */
    @Scheduled(fixedDelay = 300_000, initialDelay = 300_000)
    public void retryRecent() {
        List<Map<String, Object>> missed = jdbc.queryForList("""
                SELECT alert_no
                FROM v_alert_severity a WHERE severity_level >= 1 AND status IN (0, 1) AND notified = false
                  AND (NOT EXISTS(SELECT 1 FROM t_alert_notify_delivery d WHERE d.alert_no=a.alert_no)
                    OR EXISTS(SELECT 1 FROM t_alert_notify_delivery d JOIN t_notify_channel c ON c.id=d.channel_id
                      WHERE d.alert_no=a.alert_no AND d.delivered_at IS NULL AND d.attempts<5 AND c.enabled=true))
                ORDER BY first_time LIMIT 20
                """);
        for (Map<String, Object> a : missed) {
            onAlert((String) a.get("alert_no"));
        }
    }

    public Map<String, Object> listDeliveries(Long channelId, String status, int page, int size) {
        return listDeliveries(channelId, status, null, page, size);
    }

    public Map<String, Object> listDeliveries(Long channelId, String status, String testId, int page, int size) {
        int safePage = Math.max(1, page);
        int safeSize = Math.max(1, Math.min(size, 100));
        StringBuilder where = new StringBuilder(" WHERE 1=1");
        List<Object> args = new ArrayList<>();
        if (channelId != null && channelId > 0) {
            where.append(" AND d.channel_id = ?");
            args.add(channelId);
        }
        String normalizedStatus = status == null ? "" : status.trim();
        if (!normalizedStatus.isEmpty()) {
            if (!DELIVERY_STATUSES.contains(normalizedStatus)) {
                throw new IllegalArgumentException("无效的投递状态筛选: " + status);
            }
            where.append(" AND d.delivery_status = ?");
            args.add(normalizedStatus);
        }
        String normalizedTestId = testId == null ? "" : testId.trim();
        if (!normalizedTestId.isEmpty()) {
            where.append(" AND d.alert_no = ?");
            args.add(normalizedTestId);
        }
        String cond = where.toString();
        Long total = jdbc.queryForObject("SELECT count(*) FROM t_alert_notify_delivery d" + cond, Long.class, args.toArray());
        List<Object> pageArgs = new ArrayList<>(args);
        pageArgs.add(safeSize);
        pageArgs.add(PageBounds.offset(safePage, safeSize));
        List<Map<String, Object>> list = jdbc.queryForList("""
                SELECT d.id, d.alert_no,
                       CASE WHEN d.alert_no LIKE 'TEST-%' THEN 'test' ELSE 'alert' END AS delivery_kind,
                       CASE WHEN d.alert_no LIKE 'TEST-%' THEN d.alert_no ELSE NULL END AS test_id,
                       (SELECT al.username FROM t_audit_log al
                        WHERE al.command_id = d.alert_no AND al.action = 'notify_channel_test'
                        ORDER BY al.id DESC LIMIT 1) AS operator,
                       d.channel_id, c.name AS channel_name, c.provider,
                       a.title AS alert_title, d.attempts, d.delivery_status, d.http_status,
                       d.receipt_code, d.receipt_excerpt, d.last_error, d.attempted_at, d.delivered_at,
                       d.next_attempt_at
                FROM t_alert_notify_delivery d
                LEFT JOIN t_notify_channel c ON c.id = d.channel_id
                LEFT JOIN t_alert a ON a.alert_no = d.alert_no
                """ + cond + " ORDER BY COALESCE(d.attempted_at, d.delivered_at) DESC, d.id DESC LIMIT ? OFFSET ?",
                pageArgs.toArray());

        Map<String, Object> counts = jdbc.queryForMap("""
                SELECT COALESCE(SUM(CASE WHEN delivery_status = 'delivered' THEN 1 ELSE 0 END), 0) AS delivered,
                       COALESCE(SUM(CASE WHEN delivery_status = 'retrying' THEN 1 ELSE 0 END), 0) AS retrying,
                       COALESCE(SUM(CASE WHEN delivery_status = 'rate_limited' THEN 1 ELSE 0 END), 0) AS rate_limited,
                       COALESCE(SUM(CASE WHEN delivery_status = 'exhausted' THEN 1 ELSE 0 END), 0) AS exhausted,
                       COALESCE(SUM(CASE WHEN delivery_status = 'pending_verification' THEN 1 ELSE 0 END), 0) AS pending_verification,
                       COALESCE(SUM(CASE WHEN delivery_status = 'rejected' THEN 1 ELSE 0 END), 0) AS rejected
                FROM t_alert_notify_delivery
                """);
        return Map.of(
                "list", list,
                "total", total == null ? 0L : total,
                "summary", counts);
    }

    public Map<String, Object> getTestDelivery(String testId) {
        String normalized = testId == null ? "" : testId.trim();
        if (normalized.isEmpty() || !normalized.startsWith(TEST_DELIVERY_PREFIX)) {
            throw new IllegalArgumentException("无效的通道测试编号");
        }
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT d.id, d.alert_no, 'test' AS delivery_kind, d.alert_no AS test_id,
                       (SELECT al.username FROM t_audit_log al
                        WHERE al.command_id = d.alert_no AND al.action = 'notify_channel_test'
                        ORDER BY al.id DESC LIMIT 1) AS operator,
                       d.channel_id, c.name AS channel_name, c.provider,
                       d.attempts, d.delivery_status, d.http_status,
                       d.receipt_code, d.receipt_excerpt, d.last_error, d.attempted_at, d.delivered_at
                FROM t_alert_notify_delivery d
                LEFT JOIN t_notify_channel c ON c.id = d.channel_id
                WHERE d.alert_no = ?
                ORDER BY d.id DESC LIMIT 1
                """, normalized);
        if (rows.isEmpty()) {
            throw new IllegalArgumentException("未找到对应的测试投递记录");
        }
        return rows.getFirst();
    }

    public RetryDeliveryIntent prepareRetryDelivery(long deliveryId) {
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT id, alert_no, channel_id, delivered_at FROM t_alert_notify_delivery WHERE id = ?
                """, deliveryId);
        if (rows.isEmpty()) {
            throw new IllegalArgumentException("通知投递记录不存在");
        }
        Map<String, Object> row = rows.getFirst();
        String alertNo = (String) row.get("alert_no");
        if (alertNo != null && alertNo.startsWith(TEST_DELIVERY_PREFIX)) {
            throw new IllegalArgumentException("通道测试记录不支持告警重试，请重新发起通道测试");
        }
        if (row.get("delivered_at") != null) {
            throw new IllegalArgumentException("该通知已确认送达，无需重新投递");
        }
        long now = clock();
        String reservation = UUID.randomUUID().toString();
        int reserved = jdbc.update("""
                UPDATE t_alert_notify_delivery
                SET attempts = 0, next_attempt_at = 0, lease_until = ?, claim_token = ?, delivery_status = 'retrying'
                WHERE id = ? AND delivered_at IS NULL AND lease_until <= ?
                  AND EXISTS (SELECT 1 FROM t_notify_channel c WHERE c.id = t_alert_notify_delivery.channel_id AND c.enabled = TRUE)
                """, now + 30_000, reservation, deliveryId, now);
        if (reserved != 1) {
            throw new IllegalArgumentException("通知正在投递、已送达或通道不可用，请刷新投递记录");
        }
        return new RetryDeliveryIntent(deliveryId, alertNo, reservation);
    }

    public Map<String, Object> completeRetryDelivery(RetryDeliveryIntent intent) {
        deliverAlert(intent.alertNo(), intent);
        return jdbc.queryForMap("""
                SELECT d.id, d.alert_no,
                       CASE WHEN d.alert_no LIKE 'TEST-%' THEN 'test' ELSE 'alert' END AS delivery_kind,
                       d.channel_id, c.name AS channel_name, c.provider,
                       a.title AS alert_title, d.attempts, d.delivery_status, d.http_status,
                       d.receipt_code, d.receipt_excerpt, d.last_error, d.attempted_at, d.delivered_at,
                       d.next_attempt_at
                FROM t_alert_notify_delivery d
                LEFT JOIN t_notify_channel c ON c.id = d.channel_id
                LEFT JOIN t_alert a ON a.alert_no = d.alert_no
                WHERE d.id = ?
                """, intent.deliveryId());
    }

    public Map<String, Object> retryDelivery(long deliveryId) {
        return completeRetryDelivery(prepareRetryDelivery(deliveryId));
    }

    /** 在关键审计事务内持久化测试发送意图，审计失败时与事务一并回滚且不发起外部请求。 */
    public TestDeliveryIntent prepareTestChannel(Map<String, Object> channel, String recipientLabel) {
        if (channel == null || !(channel.get("id") instanceof Number channelIdNum)) {
            throw new IllegalArgumentException("通知通道不存在");
        }
        long channelId = channelIdNum.longValue();
        String name = String.valueOf(channel.get("name"));
        String provider = WebhookReceiptVerifier.normalizeProvider((String) channel.get("provider"));
        String url = String.valueOf(channel.get("webhook_url"));
        String label = recipientLabel == null || recipientLabel.isBlank() ? name : recipientLabel.trim();
        if (label.length() > 120) {
            label = label.substring(0, 120);
        }
        String testId = TEST_DELIVERY_PREFIX + UUID.randomUUID().toString().replace("-", "").substring(0, 16).toUpperCase();
        Long deliveryId = jdbc.queryForObject("""
                INSERT INTO t_alert_notify_delivery (
                    alert_no, channel_id, attempts, attempted_at, delivery_status, receipt_excerpt, last_error
                ) VALUES (?, ?, 0, CURRENT_TIMESTAMP, 'pending_verification', '', 'pending_delivery')
                RETURNING id
                """, Long.class, testId, channelId);
        if (deliveryId == null) {
            throw new IllegalStateException("测试投递意图写入失败");
        }
        return new TestDeliveryIntent(deliveryId, testId, channelId, name, provider, url, label);
    }

    /** 在关键审计与测试意图提交成功后向外部接收方发送测试消息，并回填实际回执。 */
    public Map<String, Object> executeTestChannel(TestDeliveryIntent intent, String operator) {
        String title = "[ALinkSec 通道测试] 接收方确认：" + intent.recipientLabel();
        Map<String, Object> details = Map.of(
                "type", "channel_connectivity_test",
                "testId", intent.testId(),
                "channelId", intent.channelId(),
                "provider", intent.provider(),
                "recipient", intent.recipientLabel());
        String payload = WebhookReceiptVerifier.buildPayload(intent.provider(), title, details);
        WebhookReceiptVerifier.ReceiptResult result = send(
                intent.webhookUrl(), payload, intent.channelName(), intent.provider(), intent.testId());

        String deliveryStatus;
        if (result.accepted()) {
            deliveryStatus = "delivered";
        } else if (result.rateLimited()) {
            deliveryStatus = "rate_limited";
        } else if (result.httpStatus() == 0 || "INVALID_RECEIPT".equals(result.receiptCode())) {
            // A lost response or an unreadable provider receipt cannot prove rejection.
            deliveryStatus = "pending_verification";
        } else {
            deliveryStatus = "rejected";
        }

        boolean receiptPersisted = true;
        String effectiveStatus = deliveryStatus;
        String effectiveError = result.error();
        try {
            persistTestReceipt(intent, result, deliveryStatus);
        } catch (RuntimeException ex) {
            receiptPersisted = false;
            effectiveStatus = "pending_verification";
            effectiveError = "receipt_persistence_failed";
            log.warn("通道测试回执持久化失败: testId={} channelId={} type={}",
                    intent.testId(), intent.channelId(), ex.getClass().getSimpleName());
        }

        boolean verificationRequired = "pending_verification".equals(effectiveStatus) || !receiptPersisted;
        Map<String, Object> out = new HashMap<>();
        out.put("testId", intent.testId());
        out.put("deliveryId", intent.deliveryId());
        out.put("channelId", intent.channelId());
        out.put("channelName", intent.channelName());
        out.put("operator", operator);
        out.put("recipient", intent.recipientLabel());
        out.put("deliveryKind", "test");
        out.put("deliveryStatus", effectiveStatus);
        out.put("accepted", receiptPersisted && result.accepted());
        out.put("observedAccepted", result.accepted());
        out.put("rateLimited", result.rateLimited());
        out.put("provider", intent.provider());
        out.put("httpStatus", result.httpStatus());
        out.put("receiptCode", result.receiptCode());
        out.put("receiptExcerpt", result.receiptExcerpt());
        out.put("error", effectiveError);
        out.put("receiptPersisted", receiptPersisted);
        out.put("verificationRequired", verificationRequired);
        return out;
    }

    protected void persistTestReceipt(TestDeliveryIntent intent, WebhookReceiptVerifier.ReceiptResult result,
                                      String deliveryStatus) {
        int updated = jdbc.update("""
                UPDATE t_alert_notify_delivery
                SET attempts = 1,
                    attempted_at = CURRENT_TIMESTAMP,
                    delivered_at = CASE WHEN ? = 1 THEN CURRENT_TIMESTAMP ELSE NULL END,
                    delivery_status = ?,
                    http_status = ?,
                    receipt_code = ?,
                    receipt_excerpt = ?,
                    last_error = ?
                WHERE id = ? AND alert_no = ?
                """,
                result.accepted() ? 1 : 0,
                deliveryStatus,
                result.httpStatus() > 0 ? result.httpStatus() : null,
                result.receiptCode(),
                result.receiptExcerpt(),
                result.error(),
                intent.deliveryId(),
                intent.testId());
        if (updated != 1) {
            throw new IllegalStateException("测试投递记录不存在或已被修改");
        }
    }

    public Map<String, Object> testChannel(Map<String, Object> channel, String recipientLabel) {
        return executeTestChannel(prepareTestChannel(channel, recipientLabel), null);
    }

    private void markCompleteIfDelivered(String alertNo) {
        jdbc.update("""
                UPDATE t_alert SET notified = NOT EXISTS (
                    SELECT 1 FROM t_alert_notify_delivery d
                    JOIN t_notify_channel c ON c.id = d.channel_id
                    WHERE d.alert_no = ? AND c.enabled = true AND d.delivered_at IS NULL
                ) WHERE alert_no = ?
                """, alertNo, alertNo);
    }

    private WebhookReceiptVerifier.ReceiptResult send(String url, String payload, String name,
                                                      String provider, String idempotency) {
        try {
            HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(5))
                    .header("Content-Type", "application/json")
                    .header("Idempotency-Key", idempotency)
                    .POST(HttpRequest.BodyPublishers.ofString(payload))
                    .build();
            HttpResponse<InputStream> resp = http.send(req, HttpResponse.BodyHandlers.ofInputStream());
            String body = readBoundedBody(resp.body());
            String retryAfter = resp.headers().firstValue("Retry-After").orElse(null);
            WebhookReceiptVerifier.ReceiptResult result = WebhookReceiptVerifier.verify(
                    provider, resp.statusCode(), body, retryAfter);
            if (!result.accepted()) {
                log.warn("通知发送未确认: channel={} provider={} status={} code={} err={}",
                        name, provider, resp.statusCode(), result.receiptCode(), result.error());
            }
            return result;
        } catch (Exception e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            log.warn("通知发送失败: channel={} provider={} type={}", name, provider, e.getClass().getSimpleName());
            String code = e instanceof java.net.http.HttpTimeoutException ? "WEBHOOK_TIMEOUT" : "WEBHOOK_UNAVAILABLE";
            String error = e instanceof java.net.http.HttpTimeoutException ? "webhook_timeout" : "webhook_unavailable";
            return new WebhookReceiptVerifier.ReceiptResult(false, false, 0L, 0, code, "", error);
        }
    }

    private static String readBoundedBody(InputStream stream) throws IOException {
        if (stream == null) {
            return "";
        }
        try (stream) {
            byte[] buf = stream.readNBytes(MAX_RESPONSE_BYTES);
            return new String(buf, StandardCharsets.UTF_8);
        }
    }
}
