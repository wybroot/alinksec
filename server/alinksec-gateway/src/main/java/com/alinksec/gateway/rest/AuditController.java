package com.alinksec.gateway.rest;

import com.alinksec.common.web.ApiResult;
import com.alinksec.service.audit.AuditService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/** 平台操作审计查询与写健康观测（写入由 AuditFilter 与关键服务事务共同完成） */
@RestController
@RequestMapping("/api/audit")
public class AuditController {

    private final AuditService auditService;

    public AuditController(AuditService auditService) {
        this.auditService = auditService;
    }

    @GetMapping("/logs")
    public ApiResult<Map<String, Object>> logs(@RequestParam(required = false) Long uid,
                                               @RequestParam(required = false) String path,
                                               @RequestParam(required = false) String action,
                                               @RequestParam(required = false) Boolean businessOk,
                                               @RequestParam(required = false) Boolean critical,
                                               @RequestParam(required = false) String commandId,
                                               @RequestParam(required = false) String targetId,
                                               @RequestParam(defaultValue = "1") int page,
                                               @RequestParam(defaultValue = "20") int size) {
        return ApiResult.ok(auditService.query(uid, path, action, businessOk, critical, commandId, targetId,
                page, Math.min(size, 100)));
    }

    @GetMapping("/health")
    public ApiResult<Map<String, Object>> health() {
        return ApiResult.ok(auditService.health());
    }
}
