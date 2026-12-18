package com.alinksec.gateway.rest;

import com.alinksec.common.web.ApiResult;
import com.alinksec.gateway.AuditContext;
import com.alinksec.service.audit.AuditEntry;
import com.alinksec.service.audit.AuditPersistenceException;
import com.alinksec.service.audit.AuditService;
import com.alinksec.service.baseline.ScapPackage;
import com.alinksec.service.baseline.ScapPackageService;
import com.alinksec.service.baseline.ScapReadiness;
import com.alinksec.service.baseline.ScapResults;
import com.alinksec.service.baseline.ScapTaskService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/baseline/scap")
public class ScapController {
    private final ScapPackageService packages;
    private final ScapTaskService tasks;
    private final JdbcTemplate jdbc;
    private volatile AuditService auditService;
    public ScapController(ScapPackageService packages,ScapTaskService tasks,JdbcTemplate jdbc) {this.packages=packages;this.tasks=tasks;this.jdbc=jdbc;}
    @Autowired(required = false)
    public void setAuditService(AuditService auditService) {
        this.auditService = auditService;
    }
    public record Selection(String packageId,List<String> agentIds,String name) {}
    @GetMapping("/packages") public ApiResult<List<Map<String,Object>>> packages() {return ApiResult.ok(packages.list());}
    @GetMapping("/packages/{id}") public ApiResult<Map<String,Object>> content(@PathVariable String id) {return ApiResult.ok(packages.detail(id));}
    @PostMapping("/packages/import") public ApiResult<Map<String,Object>> importContent(@RequestParam("file") MultipartFile file,HttpServletRequest request) throws java.io.IOException {
        if (file.getSize()>ScapPackage.MAX_ARCHIVE) throw new IllegalArgumentException("SCAP ZIP 最多 2 MiB");
        try (var input=file.getInputStream()) {return ApiResult.ok(packages.importContent(input.readNBytes(ScapPackage.MAX_ARCHIVE+1),actor(request)));}
    }
    @PostMapping("/packages/{id}/decision") public ApiResult<Map<String,Object>> decide(@PathVariable String id,@RequestBody ScapPackageService.Decision decision,HttpServletRequest request) {
        return ApiResult.ok(packages.decide(id,decision,actor(request)));
    }
    @GetMapping("/packages/{id}/content") public ResponseEntity<byte[]> downloadContent(@PathVariable String id, HttpServletRequest request) {
        var resp = attachment(packages.content(id),"application/zip","scap-content.zip");
        recordCriticalExport(request, "scap_package_download", "scap_package", id, "kind=content");
        return resp;
    }
    @GetMapping("/packages/{id}/source") public ResponseEntity<byte[]> downloadSource(@PathVariable String id, HttpServletRequest request) {
        var resp = attachment(packages.source(id),"application/zip","scap-original.zip");
        recordCriticalExport(request, "scap_package_download", "scap_package", id, "kind=source");
        return resp;
    }
    @GetMapping("/targets") public ApiResult<List<Map<String,Object>>> targets(@RequestParam(required=false) String packageId) {return ApiResult.ok(ScapReadiness.targets(jdbc,packageId));}
    @PostMapping("/tasks") public ApiResult<Map<String,String>> create(@RequestBody Selection selection,HttpServletRequest request) {
        return ApiResult.ok(Map.of("taskId",tasks.create(selection.packageId(),selection.agentIds(),selection.name(),actor(request),false)));
    }
    @GetMapping("/tasks") public ApiResult<Map<String,Object>> tasks(@RequestParam(defaultValue="1") int page,@RequestParam(defaultValue="20") int size) {return ApiResult.ok(tasks.list(page,size));}
    @GetMapping("/tasks/{id}") public ApiResult<Map<String,Object>> task(@PathVariable String id) {return ApiResult.ok(tasks.detail(id));}
    @GetMapping("/tasks/{id}/content") public ResponseEntity<byte[]> taskContent(@PathVariable String id, HttpServletRequest request) {
        var resp = attachment(tasks.content(id),"application/zip","scap-task-content.zip");
        recordCriticalExport(request, "scap_package_download", "scap_task", id, "kind=task_content");
        return resp;
    }
    @GetMapping("/tasks/{id}/agents/{agent}/evidence") public ResponseEntity<byte[]> evidence(@PathVariable String id,@PathVariable String agent, HttpServletRequest request) {
        var resp = attachment(ScapResults.export(jdbc,id,agent),"application/json","scap-evidence.json");
        recordCriticalExport(request, "scap_export", "scap_task", id + ":" + agent, null);
        return resp;
    }
    private void recordCriticalExport(HttpServletRequest request, String action, String targetType,
                                      String targetId, String detailSummary) {
        AuditContext.setAction(request, action, targetType, targetId, true);
        AuditContext.setDetailSummary(request, detailSummary);
        if (auditService != null) {
            try {
                auditService.recordCritical(new AuditEntry(
                        actor(request), AuditContext.actorUsername(request),
                        request != null ? request.getMethod() : "GET",
                        request != null ? request.getRequestURI() : "/api/baseline/scap",
                        AuditContext.clientIp(request), 200, 0,
                        action, targetType, targetId, null, true, 0, true, detailSummary));
                AuditContext.markRecorded(request);
            } catch (AuditPersistenceException failure) {
                AuditContext.markAuditFailed(request);
                throw failure;
            }
        }
    }
    private static Long actor(HttpServletRequest request) {return request.getAttribute("uid") instanceof Number n?n.longValue():null;}
    private static ResponseEntity<byte[]> attachment(byte[] data,String type,String filename) {
        return ResponseEntity.ok().header("Content-Type",type).header("Content-Disposition","attachment; filename=\""+filename+"\"")
                .header("Cache-Control","no-store").header("X-Content-Type-Options","nosniff").header("X-Content-SHA256",ScapPackage.digest(data)).body(data);
    }
}
