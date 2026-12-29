package com.alinksec.gateway.rest;

import com.alinksec.common.web.ApiResult;
import com.alinksec.gateway.AuditContext;
import com.alinksec.service.audit.AuditEntry;
import com.alinksec.service.audit.AuditPersistenceException;
import com.alinksec.service.audit.AuditService;
import com.alinksec.service.library.LibraryCatalog;
import com.alinksec.service.library.LibraryProperties;
import com.alinksec.service.library.LibrarySyncService;
import com.alinksec.service.library.LibrarySchedule;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Map;

@RestController
@RequestMapping("/api/libraries")
public class LibraryController {
    private final LibrarySyncService sync;
    private final LibraryCatalog catalog;
    private final LibraryProperties props;
    private final LibrarySchedule schedules;
    private volatile AuditService auditService;
    public LibraryController(LibrarySyncService sync, LibraryCatalog catalog, LibraryProperties props, LibrarySchedule schedules) {
        this.sync = sync; this.catalog = catalog; this.props = props; this.schedules = schedules;
    }
    @Autowired(required = false)
    public void setAuditService(AuditService auditService) {
        this.auditService = auditService;
    }
    @GetMapping public ApiResult<Map<String, Object>> status() { return ApiResult.ok(sync.status()); }
    @GetMapping("/cves")
    public ApiResult<?> cves(@RequestParam(required=false) String keyword, @RequestParam(defaultValue="1") int page,
                           @RequestParam(defaultValue="20") int size) {
        return ApiResult.ok(catalog.cveRules(keyword, Math.max(1, page), Math.max(1, Math.min(size, 100))));
    }
    @GetMapping("/cves/{cveId}/declarations")
    public ApiResult<?> declarations(@PathVariable String cveId) { return ApiResult.ok(catalog.declarations(cveId)); }
    public record SourcePolicyRequest(String tier,Integer priority,Boolean quarantined,Long revision,String note) {}
    @GetMapping("/sources/{id}/policy")
    public ApiResult<?> sourcePolicy(@PathVariable String id) {return ApiResult.ok(catalog.sourcePolicy(id));}
    @PutMapping("/sources/{id}/policy")
    public ApiResult<?> sourcePolicy(@PathVariable String id,@RequestBody SourcePolicyRequest body,HttpServletRequest request) throws Exception {
        Long actorId = actor(request);
        var result = AuditContext.runCriticalChecked(auditService, request,
                "source_policy_update", "library_source", id, null,
                () -> catalog.setSourcePolicy(id,body.tier(),body.priority(),body.quarantined(),body.revision(),actorId,body.note()),
                null, null, null);
        sync.selectionChanged();
        return ApiResult.ok(result);
    }
    @GetMapping("/selections")
    public ApiResult<?> selections(@RequestParam(defaultValue="cve")String kind,@RequestParam(required=false)String keyword,
                                  @RequestParam(defaultValue="false")boolean multiple,@RequestParam(defaultValue="1")int page,
                                  @RequestParam(defaultValue="20")int size) {
        return ApiResult.ok(catalog.selections(kind,keyword,multiple,page,size));
    }
    @GetMapping("/selection")
    public ApiResult<?> selection(@RequestParam String kind,@RequestParam String key) {return ApiResult.ok(catalog.selectionDetail(kind,key));}
    @GetMapping("/selection/candidate")
    public ApiResult<?> candidate(@RequestParam String kind,@RequestParam String key,@RequestParam String source) {
        return ApiResult.ok(catalog.selectionCandidate(kind,key,source));
    }
    @GetMapping("/selection/history")
    public ApiResult<?> selectionHistory(@RequestParam String kind,@RequestParam String key,@RequestParam(defaultValue="1")int page,
                                        @RequestParam(defaultValue="20")int size) {return ApiResult.ok(catalog.selectionHistory(kind,key,page,size));}
    public record SelectionRequest(String kind,String key,String action,String source,String contextDigest,Long revision,String note) {}
    @PostMapping("/selection/decision")
    public ApiResult<?> selectionDecision(@RequestBody SelectionRequest body,HttpServletRequest request) throws Exception {
        Long actorId = actor(request);
        var result = AuditContext.runCriticalChecked(auditService, request,
                "source_policy_update", "library_selection", body.kind() + ":" + body.key(),
                "action=" + body.action(),
                () -> catalog.decideSelection(body.kind(),body.key(),body.action(),body.source(),body.contextDigest(),body.revision(),actorId,body.note()),
                null, null, null);
        sync.selectionChanged();
        return ApiResult.ok(result);
    }
    public record GovernanceRequest(Boolean withdraw, String documentDigest, String note) {}
    @PostMapping("/sources/{id}/cves/{cveId}/decision")
    public ApiResult<?> decision(@PathVariable String id, @PathVariable String cveId,
                                @RequestBody GovernanceRequest body, HttpServletRequest request) {
        if (body.withdraw()==null) throw new IllegalArgumentException("须明确撤销或恢复声明");
        Long actorId = actor(request);
        var result = AuditContext.runCritical(auditService, request,
                "cve_decision", "cve", id + ":" + cveId, "withdraw=" + body.withdraw(),
                () -> catalog.decideCve(id,cveId,body.withdraw(),body.documentDigest(),actorId,body.note()),
                null, null, null);
        sync.recheckAssets();
        return ApiResult.ok(result);
    }
    public record RetirementRequest(String note) {}
    @PostMapping("/sources/{id}/retire")
    public ApiResult<?> retire(@PathVariable String id, @RequestBody RetirementRequest body, HttpServletRequest request) throws Exception {
        Long actorId = actor(request);
        var result = AuditContext.runCriticalChecked(auditService, request,
                "source_policy_update", "library_source", id, "action=retire",
                () -> sync.retireSource(id,actorId,body.note()),
                null, null, null);
        return ApiResult.ok(result);
    }
    @GetMapping("/sources/{id}/governance")
    public ApiResult<?> governance(@PathVariable String id, @RequestParam(defaultValue="1") int page,
                                   @RequestParam(defaultValue="20") int size) {
        return ApiResult.ok(catalog.governanceHistory(id,Math.max(1,page),Math.max(1,Math.min(size,50))));
    }
    private static Long actor(HttpServletRequest request) {
        if (!(request.getAttribute("uid") instanceof Number id)) throw new IllegalArgumentException("需要已登录账号");
        return id.longValue();
    }
    @PostMapping("/sources/{id}/preview")
    public ApiResult<?> preview(@PathVariable String id) { return ApiResult.ok(sync.preview(id)); }
    public record SyncRequest(String snapshot) {}
    @PostMapping("/sources/{id}/sync")
    public ApiResult<Map<String, Object>> synchronize(@PathVariable String id, @RequestBody(required=false) SyncRequest request) {
        return ApiResult.ok(Map.of("accepted", sync.triggerSnapshot(id, request == null ? null : request.snapshot())));
    }
    public record ScheduleRequest(Boolean enabled, Long intervalMs) {}
    @PutMapping("/sources/{id}/schedule")
    public ApiResult<?> schedule(@PathVariable String id, @RequestBody ScheduleRequest request) {
        return ApiResult.ok(schedules.update(id, request.enabled(), request.intervalMs()));
    }
    @DeleteMapping("/sources/{id}/schedule")
    public ApiResult<?> resetSchedule(@PathVariable String id) { return ApiResult.ok(schedules.reset(id)); }
    @GetMapping("/sources/{id}/advisories")
    public ApiResult<?> advisories(@PathVariable String id, @RequestParam(defaultValue="1") int page,
                                   @RequestParam(defaultValue="20") int size) {
        return ApiResult.ok(sync.nativeAdvisories(id).documents(id,page,size));
    }
    @GetMapping("/sources/{id}/advisories/{documentId}")
    public ApiResult<?> advisory(@PathVariable String id, @PathVariable String documentId) {
        return ApiResult.ok(sync.nativeAdvisories(id).detail(id,documentId));
    }
    @GetMapping("/sources/{id}/advisories/{documentId}/raw")
    public org.springframework.http.ResponseEntity<byte[]> advisoryRaw(@PathVariable String id, @PathVariable String documentId,
                                                                      HttpServletRequest request) {
        byte[] raw=sync.nativeAdvisories(id).raw(id,documentId);
        boolean gzip=raw.length>2 && raw[0]==(byte)0x1f && raw[1]==(byte)0x8b;
        String targetId = id + ":" + documentId;
        AuditContext.setAction(request, "advisory_raw_read", "advisory", targetId, true);
        if (auditService != null) {
            try {
                auditService.recordCritical(new AuditEntry(
                        AuditContext.actorUid(request), AuditContext.actorUsername(request),
                        "GET", request != null ? request.getRequestURI() : "/api/libraries/sources/" + id + "/advisories/" + documentId + "/raw",
                        AuditContext.clientIp(request), 200, 0,
                        "advisory_raw_read", "advisory", targetId, null, true, 0, true, null));
                AuditContext.markRecorded(request);
            } catch (AuditPersistenceException failure) {
                AuditContext.markAuditFailed(request);
                throw failure;
            }
        }
        return org.springframework.http.ResponseEntity.ok()
                .header("Content-Disposition","attachment; filename=advisory"+(gzip?".json.gz":".json"))
                .header("X-Content-Type-Options","nosniff")
                .header("Cache-Control","no-store")
                .header("X-Content-SHA256",sync.nativeAdvisories(id).detail(id,documentId).get("sha256").toString())
                .contentType(org.springframework.http.MediaType.APPLICATION_OCTET_STREAM).body(raw);
    }
    @GetMapping("/sources/{id}/runs")
    public ApiResult<?> runs(@PathVariable String id) { return ApiResult.ok(sync.history(id)); }
    @GetMapping("/sources/{id}/indicators")
    public ApiResult<?> indicators(@PathVariable String id,@RequestParam(defaultValue="1")int page,@RequestParam(defaultValue="20")int size){
        return ApiResult.ok(sync.nativeOpenCti(id).indicators(id,page,size));
    }
    @GetMapping("/sources/{id}/indicators/{indicatorId}")
    public ApiResult<?> indicator(@PathVariable String id,@PathVariable String indicatorId){
        return ApiResult.ok(sync.nativeOpenCti(id).detail(id,indicatorId));
    }
    @PostMapping("/cves/import")
    public ApiResult<Map<String, Object>> importCves(@RequestParam("file") MultipartFile file, HttpServletRequest request) throws Exception {
        if (file.getSize() > props.getMaxDownloadBytes()) throw new IllegalArgumentException("漏洞文件超过大小上限");
        var documents = sync.readCves(file.getInputStream());
        Long actor = request.getAttribute("uid") instanceof Number n ? n.longValue() : null;
        int count = catalog.cves("manual", documents, actor);
        sync.recheckAssets();
        return ApiResult.ok(Map.of("imported", count));
    }
}
