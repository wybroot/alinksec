package com.alinksec.gateway.rest;

import com.alinksec.common.web.ApiResult;
import com.alinksec.gateway.AuditContext;
import com.alinksec.service.audit.AuditService;
import com.alinksec.service.command.CommandService;
import com.alinksec.service.ops.PlatformHealthService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * 平台运维健康检查、巡检触发与 Prometheus 指标出口（仅 admin，BKL-048）。
 */
@RestController
@RequestMapping("/api/ops/health")
public class OpsHealthController {

    private final PlatformHealthService healthService;
    private volatile AuditService auditService;
    private volatile CommandService commandService;

    public OpsHealthController(PlatformHealthService healthService) {
        this.healthService = healthService;
    }

    @Autowired(required = false)
    public void setAuditService(AuditService auditService) {
        this.auditService = auditService;
    }

    @Autowired(required = false)
    public void setCommandService(CommandService commandService) {
        this.commandService = commandService;
    }

    @ModelAttribute
    public void securityHeaders(HttpServletResponse response) {
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("X-Content-Type-Options", "nosniff");
    }

    @GetMapping
    public ApiResult<Map<String, Object>> snapshot() {
        return ApiResult.ok(healthService.snapshot());
    }

    @PostMapping("/check")
    public ApiResult<Map<String, Object>> checkNow(HttpServletRequest request) {
        Map<String, Object> result = AuditContext.runCritical(
                auditService, request,
                "ops_health_check", "platform_health", "platform", "手动触发平台运维健康巡检",
                () -> healthService.evaluateAndNotify(),
                null, null,
                snap -> snap != null ? "overall=" + snap.get("overall") : null);
        return ApiResult.ok(result);
    }

    @GetMapping(value = "/prometheus", produces = "text/plain; version=0.0.4; charset=utf-8")
    public String prometheus() {
        return healthService.prometheusMetrics();
    }

    @GetMapping("/dispatch")
    public ApiResult<Map<String, Object>> dispatch() {
        if (commandService == null) {
            return ApiResult.ok(Map.of(
                    "config", Map.of(),
                    "queue", Map.of(),
                    "rateLimiter", Map.of(),
                    "recentBatches", java.util.List.of()
            ));
        }
        return ApiResult.ok(commandService.dispatchOverview());
    }
}
