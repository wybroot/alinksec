package com.alinksec.gateway;

import com.alinksec.service.audit.AuditEntry;
import com.alinksec.service.audit.AuditService;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

class AuditFilterTest {

    @Test
    void webhookBodyReachesControllerButIsNotRecorded() throws Exception {
        AuditService audit = mock(AuditService.class);
        AuditFilter filter = new AuditFilter(audit);
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/notify/channels");
        String body = "{\"webhookUrl\":\"https://example.test/hook?token=secret\"}";
        request.setContent(body.getBytes(StandardCharsets.UTF_8));
        request.setRemoteAddr("192.0.2.10");
        request.setAttribute("uid", 7L);
        request.setAttribute("username", "admin");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, (req, res) ->
                assertEquals(body, new String(req.getInputStream().readAllBytes(), StandardCharsets.UTF_8)));

        ArgumentCaptor<AuditEntry> captor = ArgumentCaptor.forClass(AuditEntry.class);
        verify(audit).record(captor.capture());
        AuditEntry entry = captor.getValue();
        assertEquals(7L, entry.uid());
        assertEquals("admin", entry.username());
        assertEquals("POST", entry.method());
        assertEquals("/api/notify/channels", entry.path());
        assertEquals("192.0.2.10", entry.sourceIp());
        assertEquals(200, entry.status());
        assertEquals("notify_channel_create", entry.action());
        assertTrue(entry.critical());
        assertNull(entry.detailSummary());
        assertFalse(entry.toString().contains("secret"));
        assertFalse(entry.toString().contains("webhookUrl"));
    }
}
