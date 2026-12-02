package com.alinksec.gateway;

import jakarta.servlet.http.HttpServletRequest;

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
}
