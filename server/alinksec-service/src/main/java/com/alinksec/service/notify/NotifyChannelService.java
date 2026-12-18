package com.alinksec.service.notify;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.util.List;
import java.util.Map;

@Service
public class NotifyChannelService {

    private final JdbcTemplate jdbc;

    public NotifyChannelService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public List<Map<String, Object>> list() {
        return jdbc.queryForList("""
                SELECT c.id, c.name, c.type, c.provider, c.webhook_url, c.min_severity, c.enabled, c.created_at,
                       (SELECT count(*) FROM t_alert_notify_delivery d
                        WHERE d.channel_id = c.id AND d.alert_no NOT LIKE 'TEST-%' AND d.delivery_status = 'delivered') AS delivered_count,
                       (SELECT count(*) FROM t_alert_notify_delivery d
                        WHERE d.channel_id = c.id AND d.alert_no NOT LIKE 'TEST-%' AND d.delivery_status = 'retrying') AS retrying_count,
                       (SELECT count(*) FROM t_alert_notify_delivery d
                        WHERE d.channel_id = c.id AND d.alert_no NOT LIKE 'TEST-%' AND d.delivery_status = 'rate_limited') AS rate_limited_count,
                       (SELECT count(*) FROM t_alert_notify_delivery d
                        WHERE d.channel_id = c.id AND d.alert_no NOT LIKE 'TEST-%' AND d.delivery_status = 'exhausted') AS exhausted_count,
                       (SELECT MAX(d.attempted_at) FROM t_alert_notify_delivery d
                        WHERE d.channel_id = c.id) AS last_attempted_at,
                       (SELECT d.last_error FROM t_alert_notify_delivery d
                        WHERE d.channel_id = c.id ORDER BY d.attempted_at DESC, d.id DESC LIMIT 1) AS last_error
                FROM t_notify_channel c ORDER BY c.id DESC
                """);
    }

    public Map<String, Object> findById(long id) {
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT id, name, type, provider, webhook_url, min_severity, enabled, created_at
                FROM t_notify_channel WHERE id = ?
                """, id);
        if (rows.isEmpty()) {
            throw new IllegalArgumentException("通知通道不存在");
        }
        return rows.getFirst();
    }

    public Map<String, Object> create(Map<String, Object> body) {
        Channel channel = validate(body);
        Long id = jdbc.queryForObject("""
                INSERT INTO t_notify_channel (name, type, provider, webhook_url, min_severity, enabled)
                VALUES (?, 'webhook', ?, ?, ?, ?) RETURNING id
                """, Long.class, channel.name(), channel.provider(), channel.webhookUrl(),
                channel.minSeverity(), channel.enabled());
        return findById(id);
    }

    public Map<String, Object> update(long id, Map<String, Object> body) {
        Channel channel = validate(body);
        int changed = jdbc.update("""
                UPDATE t_notify_channel SET name = ?, provider = ?, webhook_url = ?, min_severity = ?, enabled = ?
                WHERE id = ?
                """, channel.name(), channel.provider(), channel.webhookUrl(), channel.minSeverity(), channel.enabled(), id);
        if (changed == 0) {
            throw new IllegalArgumentException("通知通道不存在");
        }
        return findById(id);
    }

    public void delete(long id) {
        if (jdbc.update("DELETE FROM t_notify_channel WHERE id = ?", id) == 0) {
            throw new IllegalArgumentException("通知通道不存在");
        }
    }

    private Channel validate(Map<String, Object> body) {
        String name = string(body, "name");
        String provider = WebhookReceiptVerifier.normalizeProvider(string(body, "provider"));
        String webhookUrl = string(body, "webhookUrl");
        if (name.isBlank() || name.length() > 64) {
            throw new IllegalArgumentException("通道名称长度必须为 1 到 64 个字符");
        }
        URI uri;
        try {
            uri = URI.create(webhookUrl);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Webhook URL 格式无效");
        }
        if (!"http".equalsIgnoreCase(uri.getScheme()) && !"https".equalsIgnoreCase(uri.getScheme())
                || uri.getHost() == null || uri.getUserInfo() != null) {
            throw new IllegalArgumentException("Webhook URL 必须是无内嵌凭据的 HTTP(S) 地址");
        }
        int minSeverity = number(body.get("minSeverity"), 3);
        if (minSeverity < 1 || minSeverity > 4) {
            throw new IllegalArgumentException("最低告警级别必须在 1 到 4 之间");
        }
        Object enabledValue = body.get("enabled");
        boolean enabled = enabledValue == null || Boolean.parseBoolean(String.valueOf(enabledValue));
        return new Channel(name, provider, webhookUrl, minSeverity, enabled);
    }

    private String string(Map<String, Object> body, String field) {
        Object value = body.get(field);
        return value == null ? "" : String.valueOf(value).trim();
    }

    private int number(Object value, int fallback) {
        if (value == null) return fallback;
        if (value instanceof Number number) return number.intValue();
        try {
            return Integer.parseInt(String.valueOf(value));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("最低告警级别格式无效");
        }
    }

    private record Channel(String name, String provider, String webhookUrl, int minSeverity, boolean enabled) { }
}
