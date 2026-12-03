package com.alinksec.gateway;

import com.alinksec.service.audit.AuditEntry;
import com.alinksec.service.audit.AuditPersistenceException;
import com.alinksec.service.audit.AuditService;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.ServletException;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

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

    @Test
    void recordedByServiceDoesNotSwallowDownstreamIoException() {
        AuditService audit = mock(AuditService.class);
        AuditFilter filter = new AuditFilter(audit);
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/reports/compliance.json");
        MockHttpServletResponse response = new MockHttpServletResponse();
        IOException failure = new IOException("client disconnected while streaming");

        IOException thrown = assertThrows(IOException.class, () ->
                filter.doFilter(request, response, (req, res) -> {
                    AuditContext.markRecorded(request);
                    ((MockHttpServletResponse) res).setStatus(200);
                    throw failure;
                }));

        assertSame(failure, thrown);
        verifyNoInteractions(audit);
    }

    @Test
    void recordedByServiceDoesNotSwallowDownstreamServletException() {
        AuditService audit = mock(AuditService.class);
        AuditFilter filter = new AuditFilter(audit);
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/baseline/scap/tasks/1/agents/a1/evidence");
        MockHttpServletResponse response = new MockHttpServletResponse();
        ServletException failure = new ServletException("downstream servlet failure");

        ServletException thrown = assertThrows(ServletException.class, () ->
                filter.doFilter(request, response, (req, res) -> {
                    AuditContext.markRecorded(request);
                    ((MockHttpServletResponse) res).setStatus(200);
                    throw failure;
                }));

        assertSame(failure, thrown);
        verifyNoInteractions(audit);
    }

    @Test
    void unrecordedDownstreamExceptionRecordsSingleFailureAuditAndPropagates() {
        AuditService audit = mock(AuditService.class);
        AuditFilter filter = new AuditFilter(audit);
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/hosts/a1/collect");
        request.setAttribute("uid", 5L);
        request.setAttribute("username", "operator");
        MockHttpServletResponse response = new MockHttpServletResponse();
        IOException failure = new IOException("socket reset");

        IOException thrown = assertThrows(IOException.class, () ->
                filter.doFilter(request, response, (req, res) -> {
                    throw failure;
                }));

        assertSame(failure, thrown);
        ArgumentCaptor<AuditEntry> captor = ArgumentCaptor.forClass(AuditEntry.class);
        verify(audit, times(1)).record(captor.capture());
        AuditEntry entry = captor.getValue();
        assertEquals(500, entry.status());
        assertEquals(false, entry.businessOk());
        assertEquals(500, entry.errorCode());
        assertEquals("host_collect_now", entry.action());
    }

    @Test
    void unrecordedDownstreamExceptionWithAuditFailureAttachesSuppressedAndPropagatesOriginal() {
        AuditService audit = mock(AuditService.class);
        AuditPersistenceException auditError = new AuditPersistenceException("audit sink read-only");
        doThrow(auditError).when(audit).record(any(AuditEntry.class));
        AuditFilter filter = new AuditFilter(audit);
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/protect/actions");
        MockHttpServletResponse response = new MockHttpServletResponse();
        IOException original = new IOException("write aborted");

        IOException thrown = assertThrows(IOException.class, () ->
                filter.doFilter(request, response, (req, res) -> {
                    throw original;
                }));

        assertSame(original, thrown);
        assertEquals(1, thrown.getSuppressed().length);
        assertSame(auditError, thrown.getSuppressed()[0]);
    }

    @Test
    void errorDispatchDoesNotDoubleAudit() throws Exception {
        AuditService audit = mock(AuditService.class);
        AuditFilter filter = new AuditFilter(audit);
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/protect/actions");
        request.setDispatcherType(DispatcherType.ERROR);
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, (req, res) -> {
        });

        verifyNoInteractions(audit);
    }

    @Test
    void virusFindingsActionsInferredAsCritical() throws Exception {
        AuditService audit = mock(AuditService.class);
        AuditFilter filter = new AuditFilter(audit);
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/virus/findings/actions");
        request.setAttribute("uid", 9L);
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, (req, res) -> {
        });

        ArgumentCaptor<AuditEntry> captor = ArgumentCaptor.forClass(AuditEntry.class);
        verify(audit).record(captor.capture());
        assertEquals("virus_action", captor.getValue().action());
        assertTrue(captor.getValue().critical());
    }
}
