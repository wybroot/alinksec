package com.alinksec.gateway.rest;

import com.alinksec.common.web.ApiResult;
import com.alinksec.gateway.AuditContext;
import com.alinksec.service.audit.AuditService;
import com.alinksec.service.fix.FixTaskService;
import com.alinksec.service.fix.PatchRepoService;
import com.alinksec.service.query.FixQueryService;
import com.alinksec.service.download.AgentDownloadTokenService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.util.List;
import java.util.Map;

/**
 * 一键修复：配置类 / 软件包类任务（审批+维护窗口）/ 补丁仓库管理。
 */
@RestController
@RequestMapping("/api/fix")
public class FixController {

    private final FixTaskService taskService;
    private final FixQueryService query;
    private final PatchRepoService patchRepo;
    private final AgentDownloadTokenService downloadTokens;
    private volatile AuditService auditService;

    public FixController(FixTaskService taskService, FixQueryService query, PatchRepoService patchRepo,
                         AgentDownloadTokenService downloadTokens) {
        this.taskService = taskService;
        this.query = query;
        this.patchRepo = patchRepo;
        this.downloadTokens = downloadTokens;
    }

    @Autowired(required = false)
    public void setAuditService(AuditService auditService) {
        this.auditService = auditService;
    }

    /**
     * 创建修复任务：items = [{agentId, itemId}]（基线核查失败项，fixable=true 的才允许）。
     * Agent 执行：备份 → 执行 → 复核 → 失败回滚。
     */
    @PostMapping("/tasks")
    public ApiResult<Map<String, Object>> createTask(@RequestBody Map<String, Object> body,
                                                     HttpServletRequest request) {
        Long uid = AuditContext.actorUid(request);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> items = (List<Map<String, Object>>) body.getOrDefault("items", List.of());
        String name = (String) body.get("name");
        long taskId = AuditContext.runCritical(auditService, request,
                "fix_task_create", "fix_task", null, "type=config,items=" + items.size(),
                () -> taskService.createTask(name, items, uid),
                String::valueOf, null, null);
        return ApiResult.ok(Map.of("taskId", taskId));
    }

    @GetMapping("/tasks")
    public ApiResult<Map<String, Object>> tasks(@RequestParam(defaultValue = "1") int page,
                                                @RequestParam(defaultValue = "20") int size,
                                                @RequestParam(required = false) String taskNoPrefix) {
        return ApiResult.ok(query.tasks(Math.max(1, page), Math.max(1, Math.min(size, 100)), taskNoPrefix));
    }

    @GetMapping("/tasks/{id}/records")
    public ApiResult<Map<String, Object>> records(@PathVariable long id) {
        return ApiResult.ok(query.taskRecords(id));
    }

    @PostMapping("/tasks/package")
    public ApiResult<Map<String, Object>> createPackageTask(@RequestBody Map<String, Object> body,
                                                             HttpServletRequest request) {
        Long uid = AuditContext.actorUid(request);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> items = (List<Map<String, Object>>) body.getOrDefault("items", List.of());
        Map<String, Object> result = AuditContext.runCritical(auditService, request,
                "fix_task_create", "fix_task", null, "type=package,items=" + items.size(),
                () -> taskService.createPackageTask(
                        (String) body.get("name"), items, (String) body.get("approver"),
                        (String) body.get("windowStart"), (String) body.get("windowEnd"), uid),
                res -> String.valueOf(res.get("taskId")), null, null);
        return ApiResult.ok(result);
    }

    @PostMapping("/tasks/{id}/approve")
    public ApiResult<Map<String, Object>> approve(@PathVariable long id, @RequestBody(required=false) Map<String, Object> body,HttpServletRequest request) {
        Long uid = AuditContext.actorUid(request);
        Map<String, Object> result = AuditContext.runCritical(auditService, request,
                "fix_task_approve", "fix_task", String.valueOf(id), null,
                () -> taskService.approve(id, uid),
                null, null, res -> "state=" + res.get("state"));
        return ApiResult.ok(result);
    }

    @GetMapping("/approvers")
    public ApiResult<List<Map<String,Object>>> approvers() { return ApiResult.ok(taskService.approvers()); }

    @PostMapping("/tasks/{id}/cancel")
    public ApiResult<Map<String,Object>> cancel(@PathVariable long id,@RequestBody Map<String,Object> body,HttpServletRequest request) {
        Long uid = AuditContext.actorUid(request);
        Map<String, Object> result = AuditContext.runCritical(auditService, request,
                "fix_task_cancel", "fix_task", String.valueOf(id), null,
                () -> taskService.cancel(id, uid, (String) body.get("reason")),
                null, null, res -> "state=" + res.get("state"));
        return ApiResult.ok(result);
    }

    @GetMapping("/patches")
    public ApiResult<Map<String, Object>> patches(@RequestParam(defaultValue = "1") int page,
                                                   @RequestParam(defaultValue = "20") int size,
                                                   @RequestParam(required = false) Integer osType,
                                                   @RequestParam(required = false) String keyword) {
        return ApiResult.ok(patchRepo.list(Math.max(page, 1), Math.max(1, Math.min(size, 100)), osType, keyword));
    }

    @PostMapping("/patches")
    public ApiResult<Map<String, Object>> importPatch(@RequestParam("file") MultipartFile file,
                                                       @RequestParam int osType,
                                                       @RequestParam(required = false) String osVersion,
                                                       @RequestParam String pkgName,
                                                       @RequestParam String targetVersion,
                                                       @RequestParam(required = false) String repoType,
                                                       @RequestParam String distroId,
                                                       @RequestParam String distroVersion,
                                                       @RequestParam String architecture,
                                                       HttpServletRequest request) throws Exception {
        Long uid = request.getAttribute("uid") instanceof Number n ? n.longValue() : null;
        return ApiResult.ok(patchRepo.importPackage(file.getInputStream(), file.getOriginalFilename(), osType,
                osVersion, pkgName, targetVersion, repoType, distroId, distroVersion, architecture, uid));
    }

    @GetMapping("/patches/{id}/review-context")
    public ApiResult<Map<String, Object>> reviewContext(@PathVariable long id, @RequestParam String cveId) {
        return ApiResult.ok(patchRepo.reviewContext(id, cveId));
    }

    @PostMapping("/patches/{id}/reviews")
    public ApiResult<Map<String, Object>> reviewPatch(@PathVariable long id, @RequestBody Map<String, Object> body,
                                                       HttpServletRequest request) throws java.io.IOException {
        Long uid = request.getAttribute("uid") instanceof Number n ? n.longValue() : null;
        return ApiResult.ok(patchRepo.review(id, (String) body.get("cveId"), (String) body.get("ruleDigest"),
                (String) body.get("patchDigest"), (String) body.get("notes"), Boolean.TRUE.equals(body.get("acknowledged")), uid));
    }

    @PostMapping("/patches/{id}/reviews/{reviewId}/revoke")
    public ApiResult<Void> revokeReview(@PathVariable long id, @PathVariable String reviewId,
                                       @RequestBody Map<String, Object> body, HttpServletRequest request) {
        Long uid = request.getAttribute("uid") instanceof Number n ? n.longValue() : null;
        patchRepo.revoke(id, reviewId, uid, (String) body.get("note"));
        return ApiResult.ok();
    }

    @GetMapping("/patches/download")
    public ResponseEntity<Resource> downloadPatch(@RequestParam String filename, @RequestParam String token) throws java.io.IOException {
        if (!downloadTokens.isAuthorized(token, "patch", filename)) {
            return ResponseEntity.notFound().build();
        }
        var artifact = patchRepo.downloadPackage(filename);
        if (artifact == null) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_OCTET_STREAM)
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + filename + "\"")
                .contentLength(artifact.size())
                .body(artifact.resource());
    }
}
