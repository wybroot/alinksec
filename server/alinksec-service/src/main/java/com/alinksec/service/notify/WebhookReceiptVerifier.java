package com.alinksec.service.notify;

import com.alinksec.common.util.JsonUtils;
import com.fasterxml.jackson.databind.JsonNode;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Webhook 通道厂商回执校验、限流解析与脱敏摘要工具（BKL-037）。
 * 防止仅凭 HTTP 2xx 掩盖钉钉 / 企业微信 / 飞书等群机器人业务层拒绝、限流或未确认状态。
 */
public final class WebhookReceiptVerifier {

    public static final Set<String> PROVIDERS = Set.of("generic", "dingtalk", "wecom", "feishu");
    public static final int MAX_EXCERPT_LEN = 256;
    private static final long MIN_RETRY_AFTER_MS = 5_000L;
    private static final long MAX_RETRY_AFTER_MS = 600_000L;
    private static final long DEFAULT_RATE_LIMIT_MS = 120_000L;

    private static final Pattern SECRET_PARAM_PATTERN = Pattern.compile(
            "(?i)(access_token|token|secret|key|sign|signature)\\s*([=:])\\s*[^&\\s\"',}]+");

    private WebhookReceiptVerifier() {
    }

    public record ReceiptResult(
            boolean accepted,
            boolean rateLimited,
            long retryAfterMs,
            int httpStatus,
            String receiptCode,
            String receiptExcerpt,
            String error
    ) {
    }

    public static String normalizeProvider(String raw) {
        if (raw == null || raw.isBlank()) {
            return "generic";
        }
        String normalized = raw.trim().toLowerCase(Locale.ROOT);
        if (!PROVIDERS.contains(normalized)) {
            throw new IllegalArgumentException("不支持的 Webhook 通道类型: " + raw);
        }
        return normalized;
    }

    public static String buildPayload(String rawProvider, String title, Map<String, Object> details) {
        String provider = normalizeProvider(rawProvider);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("msgtype", "text");
        body.put("text", Map.of("content", title));
        if ("feishu".equals(provider)) {
            body.put("msg_type", "text");
            body.put("content", Map.of("text", title));
        }
        if (details != null) {
            body.put("alinksec", details);
        }
        return JsonUtils.write(body);
    }

    public static ReceiptResult verify(String rawProvider, int httpStatus, String body, String retryAfterHeader) {
        String provider = normalizeProvider(rawProvider);
        String excerpt = sanitizeExcerpt(body);
        long parsedRetryAfter = parseRetryAfterMs(retryAfterHeader);

        if (httpStatus == 429) {
            long delay = parsedRetryAfter > 0 ? parsedRetryAfter : DEFAULT_RATE_LIMIT_MS;
            return new ReceiptResult(false, true, delay, httpStatus, "HTTP_429", excerpt, "HTTP 429 rate_limited");
        }
        if (httpStatus / 100 != 2) {
            return new ReceiptResult(false, false, 0L, httpStatus, "HTTP_" + httpStatus, excerpt, "HTTP " + httpStatus);
        }

        JsonNode json = parseObject(body);
        return switch (provider) {
            case "dingtalk" -> verifyErrcode(provider, 130101, httpStatus, json, excerpt, parsedRetryAfter);
            case "wecom" -> verifyErrcode(provider, 45009, httpStatus, json, excerpt, parsedRetryAfter);
            case "feishu" -> verifyFeishu(httpStatus, json, excerpt, parsedRetryAfter);
            default -> verifyGeneric(httpStatus, json, excerpt, parsedRetryAfter);
        };
    }

    private static ReceiptResult verifyErrcode(String provider, int rateLimitCode, int httpStatus,
                                               JsonNode json, String excerpt, long retryAfterMs) {
        if (json == null || !json.has("errcode") || !json.get("errcode").isIntegralNumber()) {
            return new ReceiptResult(false, false, 0L, httpStatus, "INVALID_RECEIPT", excerpt,
                    provider + "_rejected(invalid_receipt)");
        }
        int errcode = json.get("errcode").asInt();
        if (errcode == 0) {
            return new ReceiptResult(true, false, 0L, httpStatus, "0", excerpt, null);
        }
        boolean limited = errcode == rateLimitCode;
        long delay = limited ? (retryAfterMs > 0 ? retryAfterMs : DEFAULT_RATE_LIMIT_MS) : 0L;
        return new ReceiptResult(false, limited, delay, httpStatus, String.valueOf(errcode), excerpt,
                provider + "_rejected(" + errcode + ")");
    }

    private static ReceiptResult verifyFeishu(int httpStatus, JsonNode json, String excerpt, long retryAfterMs) {
        if (json == null) {
            return new ReceiptResult(false, false, 0L, httpStatus, "INVALID_RECEIPT", excerpt,
                    "feishu_rejected(invalid_receipt)");
        }
        JsonNode codeNode = json.has("code") && json.get("code").isIntegralNumber()
                ? json.get("code")
                : (json.has("StatusCode") && json.get("StatusCode").isIntegralNumber() ? json.get("StatusCode") : null);
        if (codeNode == null) {
            return new ReceiptResult(false, false, 0L, httpStatus, "INVALID_RECEIPT", excerpt,
                    "feishu_rejected(invalid_receipt)");
        }
        int code = codeNode.asInt();
        if (code == 0) {
            return new ReceiptResult(true, false, 0L, httpStatus, "0", excerpt, null);
        }
        boolean limited = code == 11232;
        long delay = limited ? (retryAfterMs > 0 ? retryAfterMs : DEFAULT_RATE_LIMIT_MS) : 0L;
        return new ReceiptResult(false, limited, delay, httpStatus, String.valueOf(code), excerpt,
                "feishu_rejected(" + code + ")");
    }

    private static ReceiptResult verifyGeneric(int httpStatus, JsonNode json, String excerpt, long retryAfterMs) {
        if (json == null) {
            return new ReceiptResult(true, false, 0L, httpStatus, "HTTP_" + httpStatus, excerpt, null);
        }
        if (json.has("errcode") && json.get("errcode").isIntegralNumber() && json.get("errcode").asInt() != 0) {
            String code = String.valueOf(json.get("errcode").asInt());
            return new ReceiptResult(false, retryAfterMs > 0, retryAfterMs, httpStatus, code, excerpt,
                    "business_rejected(" + code + ")");
        }
        if (json.has("StatusCode") && json.get("StatusCode").isIntegralNumber() && json.get("StatusCode").asInt() != 0) {
            String code = String.valueOf(json.get("StatusCode").asInt());
            return new ReceiptResult(false, retryAfterMs > 0, retryAfterMs, httpStatus, code, excerpt,
                    "business_rejected(" + code + ")");
        }
        if (json.has("code") && json.get("code").isIntegralNumber()) {
            int code = json.get("code").asInt();
            if (code != 0 && code != 200) {
                return new ReceiptResult(false, retryAfterMs > 0, retryAfterMs, httpStatus, String.valueOf(code), excerpt,
                        "business_rejected(" + code + ")");
            }
            return new ReceiptResult(true, false, 0L, httpStatus, String.valueOf(code), excerpt, null);
        }
        if (json.has("ok") && json.get("ok").isBoolean() && !json.get("ok").booleanValue()) {
            return new ReceiptResult(false, false, 0L, httpStatus, "OK_FALSE", excerpt,
                    "business_rejected(ok=false)");
        }
        if (json.has("success") && json.get("success").isBoolean() && !json.get("success").booleanValue()) {
            return new ReceiptResult(false, false, 0L, httpStatus, "SUCCESS_FALSE", excerpt,
                    "business_rejected(success=false)");
        }
        String code = json.has("errcode") && json.get("errcode").isIntegralNumber() ? "0" : "OK";
        return new ReceiptResult(true, false, 0L, httpStatus, code, excerpt, null);
    }

    private static JsonNode parseObject(String body) {
        if (body == null || body.isBlank()) {
            return null;
        }
        String trimmed = body.trim();
        if (!trimmed.startsWith("{")) {
            return null;
        }
        try {
            JsonNode node = JsonUtils.read(trimmed);
            return node != null && node.isObject() ? node : null;
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    public static long parseRetryAfterMs(String retryAfterHeader) {
        if (retryAfterHeader == null || retryAfterHeader.isBlank()) {
            return 0L;
        }
        try {
            long seconds = Long.parseLong(retryAfterHeader.trim());
            if (seconds <= 0) {
                return 0L;
            }
            long ms = seconds * 1_000L;
            return Math.max(MIN_RETRY_AFTER_MS, Math.min(MAX_RETRY_AFTER_MS, ms));
        } catch (NumberFormatException ignored) {
            return 0L;
        }
    }

    public static String sanitizeExcerpt(String raw) {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        String compact = raw.replace('\r', ' ').replace('\n', ' ').replace('\t', ' ').trim();
        compact = SECRET_PARAM_PATTERN.matcher(compact).replaceAll("$1$2***");
        if (compact.length() > MAX_EXCERPT_LEN) {
            return compact.substring(0, MAX_EXCERPT_LEN);
        }
        return compact;
    }
}
