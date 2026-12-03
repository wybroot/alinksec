package com.alinksec.gateway;

import com.alinksec.service.audit.AuditEntry;
import com.alinksec.service.audit.AuditPersistenceException;
import com.alinksec.service.audit.AuditService;
import jakarta.servlet.http.HttpServletRequest;

import java.util.function.Function;
import java.util.function.Supplier;

/**
 * Per-request metadata used by controllers/services to enrich {@link AuditFilter}
 * with business action, target identity, command correlation, and business outcome.
 */
public final class AuditContext {

    public static final String ATTR = AuditContext.class.getName();

    private String action;
    private String targetType;
    private String targetId;
    private String commandId;
    private String detailSummary;
    private Boolean critical;
    private Boolean businessOk;
    private Integer errorCode;
    private boolean recordedByService;
    private boolean auditFailedByService;

    private AuditContext() {
    }

    public static AuditContext getOrCreate(HttpServletRequest request) {
        if (request == null) {
            return new AuditContext();
        }
        Object existing = request.getAttribute(ATTR);
        if (existing instanceof AuditContext ctx) {
            return ctx;
        }
        AuditContext created = new AuditContext();
        request.setAttribute(ATTR, created);
        return created;
    }

    public static AuditContext find(HttpServletRequest request) {
        if (request == null) {
            return null;
        }
        return request.getAttribute(ATTR) instanceof AuditContext ctx ? ctx : null;
    }

    public static void setAction(HttpServletRequest request, String action,
                                 String targetType, String targetId, boolean critical) {
        if (request == null) {
            return;
        }
        AuditContext ctx = getOrCreate(request);
        ctx.action = action;
        ctx.targetType = targetType;
        ctx.targetId = targetId;
        ctx.critical = critical;
    }

    public static void setCommandId(HttpServletRequest request, String commandId) {
        if (request == null || commandId == null || commandId.isBlank()) {
            return;
        }
        getOrCreate(request).commandId = commandId;
    }

    public static void setDetailSummary(HttpServletRequest request, String detailSummary) {
        if (request == null || detailSummary == null || detailSummary.isBlank()) {
            return;
        }
        getOrCreate(request).detailSummary = detailSummary;
    }

    public static void markRecorded(HttpServletRequest request) {
        if (request == null) {
            return;
        }
        getOrCreate(request).recordedByService = true;
    }

    public static void markAuditFailed(HttpServletRequest request) {
        if (request == null) {
            return;
        }
        getOrCreate(request).auditFailedByService = true;
    }

    /**
     * Execute critical business work and persist its critical audit row within one transaction,
     * falling back to direct execution in standalone unit tests without an injected {@link AuditService}.
     */
    public static <T> T runCritical(AuditService auditService, HttpServletRequest request,
                                    String action, String targetType, String initialTargetId,
                                    String detailSummary, Supplier<T> work,
                                    Function<T, String> targetIdFn, Function<T, String> commandIdFn,
                                    Function<T, String> detailSummaryFn) {
        try {
            return runCriticalChecked(auditService, request, action, targetType, initialTargetId,
                    detailSummary, work::get, targetIdFn, commandIdFn, detailSummaryFn);
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** Overload of {@link #runCritical} for void operations with static audit metadata. */
    public static void runCritical(AuditService auditService, HttpServletRequest request,
                                   String action, String targetType, String targetId,
                                   String detailSummary, Runnable work) {
        runCritical(auditService, request, action, targetType, targetId, detailSummary, () -> {
            work.run();
            return null;
        }, null, null, null);
    }

    /** Checked-exception variant of {@link #runCritical}. */
    public static <T> T runCriticalChecked(AuditService auditService, HttpServletRequest request,
                                           String action, String targetType, String initialTargetId,
                                           String detailSummary, AuditService.CriticalWork<T> work,
                                           Function<T, String> targetIdFn,
                                           Function<T, String> commandIdFn,
                                           Function<T, String> detailSummaryFn) throws Exception {
        setAction(request, action, targetType, initialTargetId, true);
        setDetailSummary(request, detailSummary);
        if (auditService == null) {
            T result = work.execute();
            applyResolvedMetadata(request, action, targetType, result, targetIdFn, commandIdFn, detailSummaryFn);
            return result;
        }
        try {
            T result = auditService.runCriticalChecked(work, out -> {
                String resolvedTargetId = resolve(targetIdFn, out, initialTargetId);
                String resolvedCommandId = resolve(commandIdFn, out, null);
                String resolvedSummary = resolve(detailSummaryFn, out, detailSummary);
                String method = request != null && request.getMethod() != null
                        ? request.getMethod().toUpperCase() : "POST";
                String uri = request != null && request.getRequestURI() != null
                        ? request.getRequestURI() : "/";
                return new AuditEntry(
                        actorUid(request),
                        actorUsername(request),
                        method,
                        uri,
                        clientIp(request),
                        200,
                        0,
                        action,
                        targetType,
                        resolvedTargetId,
                        resolvedCommandId,
                        true,
                        0,
                        true,
                        resolvedSummary);
            });
            applyResolvedMetadata(request, action, targetType, result, targetIdFn, commandIdFn, detailSummaryFn);
            markRecorded(request);
            return result;
        } catch (AuditPersistenceException failure) {
            markAuditFailed(request);
            throw failure;
        }
    }

    private static <T> void applyResolvedMetadata(HttpServletRequest request, String action, String targetType,
                                                  T result, Function<T, String> targetIdFn,
                                                  Function<T, String> commandIdFn,
                                                  Function<T, String> detailSummaryFn) {
        if (targetIdFn != null) {
            String resolvedTargetId = targetIdFn.apply(result);
            if (resolvedTargetId != null) {
                setAction(request, action, targetType, resolvedTargetId, true);
            }
        }
        if (commandIdFn != null) {
            setCommandId(request, commandIdFn.apply(result));
        }
        if (detailSummaryFn != null) {
            setDetailSummary(request, detailSummaryFn.apply(result));
        }
    }

    private static <T> String resolve(Function<T, String> fn, T result, String fallback) {
        if (fn == null) {
            return fallback;
        }
        String value = fn.apply(result);
        return value != null ? value : fallback;
    }

    public static String clientIp(HttpServletRequest request) {
        if (request == null) {
            return null;
        }
        String fwd = request.getHeader("X-Forwarded-For");
        return fwd != null && !fwd.isBlank() ? fwd.split(",")[0].trim() : request.getRemoteAddr();
    }

    public static Long actorUid(HttpServletRequest request) {
        return request != null && request.getAttribute("uid") instanceof Number n ? n.longValue() : null;
    }

    public static String actorUsername(HttpServletRequest request) {
        return request != null && request.getAttribute("username") instanceof String s ? s : null;
    }

    public String getAction() {
        return action;
    }

    public void setAction(String action) {
        this.action = action;
    }

    public String getTargetType() {
        return targetType;
    }

    public void setTargetType(String targetType) {
        this.targetType = targetType;
    }

    public String getTargetId() {
        return targetId;
    }

    public void setTargetId(String targetId) {
        this.targetId = targetId;
    }

    public String getCommandId() {
        return commandId;
    }

    public void setCommandId(String commandId) {
        this.commandId = commandId;
    }

    public String getDetailSummary() {
        return detailSummary;
    }

    public void setDetailSummary(String detailSummary) {
        this.detailSummary = detailSummary;
    }

    public Boolean getCritical() {
        return critical;
    }

    public void setCritical(Boolean critical) {
        this.critical = critical;
    }

    public Boolean getBusinessOk() {
        return businessOk;
    }

    public void setBusinessOk(Boolean businessOk) {
        this.businessOk = businessOk;
    }

    public Integer getErrorCode() {
        return errorCode;
    }

    public void setErrorCode(Integer errorCode) {
        this.errorCode = errorCode;
    }

    public boolean isRecordedByService() {
        return recordedByService;
    }

    public void setRecordedByService(boolean recordedByService) {
        this.recordedByService = recordedByService;
    }

    public boolean isAuditFailedByService() {
        return auditFailedByService;
    }

    public void setAuditFailedByService(boolean auditFailedByService) {
        this.auditFailedByService = auditFailedByService;
    }
}
