package com.alinksec.gateway.rest;

import com.alinksec.common.web.ApiResult;
import com.alinksec.gateway.AuditContext;
import com.alinksec.service.audit.AuditService;
import com.alinksec.service.notify.NotifyChannelService;
import com.alinksec.service.notify.NotifyService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/notify/channels")
public class NotifyChannelController {

    private final NotifyChannelService channels;
    private volatile AuditService auditService;
    private volatile NotifyService notifyService;

    public NotifyChannelController(NotifyChannelService channels) {
        this.channels = channels;
    }

    @Autowired(required = false)
    public void setAuditService(AuditService auditService) {
        this.auditService = auditService;
    }

    @Autowired(required = false)
    public void setNotifyService(NotifyService notifyService) {
        this.notifyService = notifyService;
    }

    @GetMapping
    public ApiResult<List<Map<String, Object>>> list() {
        return ApiResult.ok(channels.list());
    }

    @PostMapping
    public ApiResult<Map<String, Object>> create(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        Map<String, Object> created = AuditContext.runCritical(auditService, request,
                "notify_channel_create", "notify_channel", null, null,
                () -> channels.create(body),
                res -> res != null && res.get("id") != null ? String.valueOf(res.get("id")) : null,
                null, null);
        return ApiResult.ok(created);
    }

    @PutMapping("/{id}")
    public ApiResult<Map<String, Object>> update(@PathVariable long id, @RequestBody Map<String, Object> body,
                                                 HttpServletRequest request) {
        Map<String, Object> updated = AuditContext.runCritical(auditService, request,
                "notify_channel_update", "notify_channel", String.valueOf(id), null,
                () -> channels.update(id, body),
                null, null, null);
        return ApiResult.ok(updated);
    }

    @DeleteMapping("/{id}")
    public ApiResult<Void> delete(@PathVariable long id, HttpServletRequest request) {
        AuditContext.runCritical(auditService, request,
                "notify_channel_delete", "notify_channel", String.valueOf(id), null,
                () -> channels.delete(id));
        return ApiResult.ok();
    }

    @PostMapping("/{id}/test")
    public ApiResult<Map<String, Object>> test(@PathVariable long id,
                                               @RequestBody(required = false) Map<String, Object> body,
                                               HttpServletRequest request) {
        Map<String, Object> safeBody = body == null ? Map.of() : body;
        if (!Boolean.TRUE.equals(safeBody.get("recipientConfirmed"))) {
            throw new IllegalArgumentException("发送测试前请先确认测试接收方");
        }
        if (notifyService == null) {
            throw new IllegalStateException("通知投递服务不可用");
        }
        String recipient = safeBody.get("recipient") == null ? "" : String.valueOf(safeBody.get("recipient")).trim();
        NotifyService.TestDeliveryIntent intent = AuditContext.runCritical(auditService, request,
                "notify_channel_test", "notify_channel", String.valueOf(id), null,
                () -> notifyService.prepareTestChannel(channels.findById(id), recipient),
                null,
                NotifyService.TestDeliveryIntent::testId,
                created -> "testId=" + created.testId() + ",recipient=" + created.recipientLabel());
        Map<String, Object> result = notifyService.executeTestChannel(intent, AuditContext.actorUsername(request));
        return ApiResult.ok(result);
    }
}
