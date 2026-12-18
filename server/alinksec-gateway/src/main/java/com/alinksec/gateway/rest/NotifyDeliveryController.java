package com.alinksec.gateway.rest;

import com.alinksec.common.web.ApiResult;
import com.alinksec.gateway.AuditContext;
import com.alinksec.service.audit.AuditService;
import com.alinksec.service.notify.NotifyService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/notify/deliveries")
public class NotifyDeliveryController {

    private final NotifyService notifyService;
    private volatile AuditService auditService;

    public NotifyDeliveryController(NotifyService notifyService) {
        this.notifyService = notifyService;
    }

    @Autowired(required = false)
    public void setAuditService(AuditService auditService) {
        this.auditService = auditService;
    }

    @GetMapping
    public ApiResult<Map<String, Object>> list(@RequestParam(required = false) Long channelId,
                                               @RequestParam(required = false) String status,
                                               @RequestParam(required = false) String testId,
                                               @RequestParam(defaultValue = "1") int page,
                                               @RequestParam(defaultValue = "20") int size) {
        return ApiResult.ok(notifyService.listDeliveries(channelId, status, testId, page, size));
    }

    @GetMapping("/test/{testId}")
    public ApiResult<Map<String, Object>> testDetail(@PathVariable String testId) {
        return ApiResult.ok(notifyService.getTestDelivery(testId));
    }

    @PostMapping("/{id}/retry")
    public ApiResult<Map<String, Object>> retry(@PathVariable long id, HttpServletRequest request) {
        NotifyService.RetryDeliveryIntent intent = AuditContext.runCritical(auditService, request,
                "notify_delivery_retry", "notify_delivery", String.valueOf(id), null,
                () -> notifyService.prepareRetryDelivery(id),
                null, null,
                prepared -> "alertNo=" + prepared.alertNo());
        return ApiResult.ok(notifyService.completeRetryDelivery(intent));
    }
}
