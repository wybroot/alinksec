package com.alinksec.gateway.rest;

import com.alinksec.common.web.ApiResult;
import com.alinksec.gateway.AuditContext;
import com.alinksec.service.audit.AuditService;
import com.alinksec.service.ops.DataRetentionService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * 全平台数据保留生命周期、容量监控、试算与归档清理出口（仅 admin，BKL-047）。
 */
@RestController
@RequestMapping("/api/ops/retention")
public class OpsRetentionController {

    private final DataRetentionService retentionService;
    private volatile AuditService auditService;

    public OpsRetentionController(DataRetentionService retentionService) {
        this.retentionService = retentionService;
    }

    @Autowired
    public void setAuditService(AuditService auditService) {
        this.auditService = auditService;
    }

    @ModelAttribute
    public void securityHeaders(HttpServletResponse response) {
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("X-Content-Type-Options", "nosniff");
    }

    @GetMapping
    public ApiResult<Map<String, Object>> overview() {
        return ApiResult.ok(retentionService.overview());
    }

    public record RunRequest(String domain, Boolean dryRun) {}

    @PostMapping("/run")
    public ApiResult<Map<String, Object>> run(
            @RequestBody(required = false) RunRequest body,
            HttpServletRequest request) {
        String domain = body == null || body.domain() == null || body.domain().isBlank() ? "all" : body.domain().trim();
        boolean dryRun = body != null && Boolean.TRUE.equals(body.dryRun());
        // Archives and artifact deletions cannot be rolled back by JDBC. Commit
        // the validated request first. Each domain records its own actual outcome.
        String accepted = AuditContext.runCritical(
                auditService, request, "ops_retention_run", "retention", domain, null,
                () -> DataRetentionService.normalizeDomain(domain),
                normalized -> normalized, null,
                normalized -> "intent=retention,domain=" + normalized + ",dryRun=" + dryRun);
        return ApiResult.ok(retentionService.run(accepted, dryRun ? "dry_run" : "manual", dryRun));
    }
}
