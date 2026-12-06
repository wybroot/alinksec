package com.alinksec.service.notify;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class WebhookReceiptVerifierTest {

    @Test
    void providerValidationAndNormalization() {
        assertEquals("generic", WebhookReceiptVerifier.normalizeProvider(null));
        assertEquals("generic", WebhookReceiptVerifier.normalizeProvider("  "));
        assertEquals("dingtalk", WebhookReceiptVerifier.normalizeProvider(" DingTalk "));
        assertEquals("wecom", WebhookReceiptVerifier.normalizeProvider("WECOM"));
        assertEquals("feishu", WebhookReceiptVerifier.normalizeProvider("Feishu"));
        assertThrows(IllegalArgumentException.class, () -> WebhookReceiptVerifier.normalizeProvider("slack"));
    }

    @Test
    void dingtalkAndWecomRequireErrcodeZeroOn2xx() {
        var dtFail = WebhookReceiptVerifier.verify("dingtalk", 200, "{\"errcode\":310000,\"errmsg\":\"sign not match\"}", null);
        assertFalse(dtFail.accepted());
        assertFalse(dtFail.rateLimited());
        assertEquals("310000", dtFail.receiptCode());
        assertEquals("dingtalk_rejected(310000)", dtFail.error());

        var dtRate = WebhookReceiptVerifier.verify("dingtalk", 200, "{\"errcode\":130101,\"errmsg\":\"too fast\"}", null);
        assertFalse(dtRate.accepted());
        assertTrue(dtRate.rateLimited());
        assertTrue(dtRate.retryAfterMs() >= 120_000L);

        var dtOk = WebhookReceiptVerifier.verify("dingtalk", 200, "{\"errcode\":0,\"errmsg\":\"ok\"}", null);
        assertTrue(dtOk.accepted());
        assertEquals("0", dtOk.receiptCode());

        var wcFail = WebhookReceiptVerifier.verify("wecom", 200, "{\"errcode\":45009,\"errmsg\":\"api freq out of limit\"}", null);
        assertFalse(wcFail.accepted());
        assertTrue(wcFail.rateLimited());
        assertEquals("45009", wcFail.receiptCode());

        var wcOk = WebhookReceiptVerifier.verify("wecom", 200, "{\"errcode\":0,\"errmsg\":\"ok\"}", null);
        assertTrue(wcOk.accepted());
    }

    @Test
    void feishuChecksCodeOrStatusCodeAndBuildsCompatPayload() {
        String payload = WebhookReceiptVerifier.buildPayload("feishu", "test-title", Map.of("alertNo", "A-1"));
        assertTrue(payload.contains("\"msg_type\":\"text\""));
        assertTrue(payload.contains("\"msgtype\":\"text\""));

        var fFail = WebhookReceiptVerifier.verify("feishu", 200, "{\"code\":11232,\"msg\":\"rate limit\"}", null);
        assertFalse(fFail.accepted());
        assertTrue(fFail.rateLimited());

        var fStatusOk = WebhookReceiptVerifier.verify("feishu", 200, "{\"StatusCode\":0,\"StatusMessage\":\"success\"}", null);
        assertTrue(fStatusOk.accepted());
        assertEquals("0", fStatusOk.receiptCode());
    }

    @Test
    void genericHttp429RetryAfterClampingAndExcerptRedaction() {
        var r429 = WebhookReceiptVerifier.verify("generic", 429, "access_token=secret12345&status=limited", "3");
        assertFalse(r429.accepted());
        assertTrue(r429.rateLimited());
        assertEquals(5_000L, r429.retryAfterMs());
        assertFalse(r429.receiptExcerpt().contains("secret12345"));
        assertTrue(r429.receiptExcerpt().contains("access_token=***"));

        var rHuge = WebhookReceiptVerifier.verify("generic", 429, "", "9999");
        assertEquals(600_000L, rHuge.retryAfterMs());

        var r204 = WebhookReceiptVerifier.verify("generic", 204, "", null);
        assertTrue(r204.accepted());

        var rFalse = WebhookReceiptVerifier.verify("generic", 200, "{\"ok\":false,\"msg\":\"bad\"}", null);
        assertFalse(rFalse.accepted());
    }
}
