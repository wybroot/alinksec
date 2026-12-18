package com.alinksec.gateway;

import com.alinksec.service.audit.AuditEntry;
import com.alinksec.service.audit.AuditPersistenceException;
import com.alinksec.service.audit.AuditService;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * REST 操作与敏感读取审计入口（docs/01 §6.1 & BKL-035）：
 * 拦截 /api/** 的写操作与敏感导出/原文读取，写入结构化审计（操作人/动作/目标/关联指令/业务成败）。
 */
@Component
public class AuditFilter extends OncePerRequestFilter {

    private static final Pattern EVIDENCE_DOWNLOAD = Pattern.compile("^/api/evidence/([^/]+)/download$");
    private static final Pattern EVIDENCE_SAMPLES = Pattern.compile("^/api/evidence/targets/([^/]+)/samples$");
    private static final Pattern REPORT_SNAPSHOT_EXPORT = Pattern.compile("^/api/reports/snapshots/([^/]+)/export\\.([^/]+)$");
    private static final Pattern SCAP_EVIDENCE = Pattern.compile("^/api/baseline/scap/tasks/([^/]+)/agents/([^/]+)/evidence$");
    private static final Pattern SCAP_PKG_DOWNLOAD = Pattern.compile("^/api/baseline/scap/packages/([^/]+)/(content|source)$");
    private static final Pattern SCAP_TASK_CONTENT = Pattern.compile("^/api/baseline/scap/tasks/([^/]+)/content$");
    private static final Pattern LOG_DETAIL = Pattern.compile("^/api/logs/([^/]+)$");
    private static final Pattern ADVISORY_RAW = Pattern.compile("^/api/libraries/sources/([^/]+)/advisories/([^/]+)/raw$");
    private static final Pattern PROTECT_RULE = Pattern.compile("^/api/protect/rules/([^/]+)$");
    private static final Pattern HOST_OP = Pattern.compile("^/api/hosts/([^/]+)/(isolate|unisolate|collect|uninstall-token|revoke|re-enroll-token)$");
    private static final Pattern HOST_CERT_ROTATE = Pattern.compile("^/api/hosts/([^/]+)/cert/rotate$");
    private static final Pattern ENROLL_TOKEN_REVOKE = Pattern.compile("^/api/hosts/enroll-tokens/([^/]+)/revoke$");
    private static final Pattern ALERT_HANDLE = Pattern.compile("^/api/alerts/([^/]+)/handle$");
    private static final Pattern FIX_TASK_OP = Pattern.compile("^/api/fix/tasks/([^/]+)/(approve|cancel)$");
    private static final Pattern SOURCE_POLICY = Pattern.compile("^/api/libraries/sources/([^/]+)/(retire|policy|tier)$");
    private static final Pattern CVE_DECISION = Pattern.compile("^/api/libraries/sources/([^/]+)/cves/([^/]+)/decision$");
    private static final Pattern NOTIFY_CHANNEL_ID = Pattern.compile("^/api/notify/channels/([^/]+)$");
    private static final Pattern NOTIFY_CHANNEL_TEST = Pattern.compile("^/api/notify/channels/([^/]+)/test$");
    private static final Pattern NOTIFY_DELIVERY_RETRY = Pattern.compile("^/api/notify/deliveries/([^/]+)/retry$");

    private final AuditService auditService;

    public AuditFilter(AuditService auditService) {
        this.auditService = auditService;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return DispatcherType.ERROR.equals(request.getDispatcherType());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        String method = request.getMethod() == null ? "" : request.getMethod().toUpperCase();
        String uri = request.getRequestURI() == null ? "" : request.getRequestURI();
        if (!shouldAudit(method, uri)) {
            chain.doFilter(request, response);
            return;
        }
        long start = System.currentTimeMillis();
        Throwable downstreamError = null;
        try {
            chain.doFilter(request, response);
        } catch (Throwable error) {
            downstreamError = error;
            throw error;
        } finally {
            AuditContext ctx = AuditContext.find(request);
            int rawStatus = response.getStatus();
            boolean recorded = ctx != null && ctx.isRecordedByService();
            boolean auditFailed = ctx != null && ctx.isAuditFailedByService();
            boolean skipAudit = auditFailed || (recorded && (downstreamError != null || rawStatus < 400));
            if (!skipAudit) {
                int effectiveStatus = downstreamError != null && rawStatus < 400
                        ? HttpServletResponse.SC_INTERNAL_SERVER_ERROR
                        : rawStatus;
                Long uid = request.getAttribute("uid") instanceof Number n ? n.longValue() : null;
                String username = request.getAttribute("username") instanceof String s ? s : null;
                Inferred inferred = infer(method, uri);
                String action = ctx != null && ctx.getAction() != null ? ctx.getAction() : inferred.action();
                String targetType = ctx != null && ctx.getTargetType() != null ? ctx.getTargetType() : inferred.targetType();
                String targetId = ctx != null && ctx.getTargetId() != null ? ctx.getTargetId() : inferred.targetId();
                String commandId = ctx != null ? ctx.getCommandId() : null;
                String detailSummary = ctx != null ? ctx.getDetailSummary() : null;
                boolean critical = (ctx != null && ctx.getCritical() != null)
                        ? ctx.getCritical()
                        : (inferred.critical() || AuditService.isCriticalAction(action));
                Boolean businessOk = downstreamError != null
                        ? Boolean.FALSE
                        : (ctx != null && ctx.getBusinessOk() != null
                        ? ctx.getBusinessOk()
                        : (effectiveStatus >= 200 && effectiveStatus < 400));
                Integer errorCode = downstreamError != null
                        ? (ctx != null && ctx.getErrorCode() != null && ctx.getErrorCode() != 0
                        ? ctx.getErrorCode()
                        : effectiveStatus)
                        : (ctx != null && ctx.getErrorCode() != null
                        ? ctx.getErrorCode()
                        : (effectiveStatus >= 400 ? effectiveStatus : 0));

                AuditEntry entry = new AuditEntry(
                        uid, username, method, uri, clientIp(request), effectiveStatus,
                        (int) Math.max(0L, System.currentTimeMillis() - start),
                        action, targetType, targetId, commandId, businessOk, errorCode, critical, detailSummary
                );
                try {
                    auditService.record(entry);
                } catch (AuditPersistenceException failure) {
                    if (downstreamError != null) {
                        downstreamError.addSuppressed(failure);
                    } else if (!response.isCommitted()) {
                        response.resetBuffer();
                        response.setStatus(HttpServletResponse.SC_INTERNAL_SERVER_ERROR);
                        response.setContentType("application/json;charset=UTF-8");
                        response.getWriter().write("{\"code\":50000,\"msg\":\"关键操作审计写入失败，操作已拒绝\",\"data\":null}");
                        response.flushBuffer();
                    }
                }
            }
        }
    }

    static boolean shouldAudit(String method, String uri) {
        if (!uri.startsWith("/api/")) {
            return false;
        }
        if ("POST".equals(method) || "PUT".equals(method)
                || "DELETE".equals(method) || "PATCH".equals(method)) {
            return true;
        }
        if (!"GET".equals(method)) {
            return false;
        }
        if (uri.equals("/api/evidence")
                || EVIDENCE_DOWNLOAD.matcher(uri).matches()
                || EVIDENCE_SAMPLES.matcher(uri).matches()) {
            return true;
        }
        if (uri.startsWith("/api/reports/compliance.")
                || REPORT_SNAPSHOT_EXPORT.matcher(uri).matches()) {
            return true;
        }
        if (SCAP_EVIDENCE.matcher(uri).matches()
                || SCAP_PKG_DOWNLOAD.matcher(uri).matches()
                || SCAP_TASK_CONTENT.matcher(uri).matches()) {
            return true;
        }
        if (uri.equals("/api/logs")
                || (LOG_DETAIL.matcher(uri).matches() && !uri.equals("/api/logs/export"))) {
            return true;
        }
        return ADVISORY_RAW.matcher(uri).matches();
    }

    private record Inferred(String action, String targetType, String targetId, boolean critical) {}

    private static Inferred infer(String method, String uri) {
        Matcher m;
        if ((m = EVIDENCE_DOWNLOAD.matcher(uri)).matches()) {
            return new Inferred("evidence_download", "evidence", m.group(1), true);
        }
        if ((m = EVIDENCE_SAMPLES.matcher(uri)).matches()) {
            return new Inferred("evidence_samples_read", "agent", m.group(1), false);
        }
        if ("GET".equals(method) && "/api/evidence".equals(uri)) {
            return new Inferred("evidence_list", "evidence", null, false);
        }
        if ("POST".equals(method) && "/api/evidence".equals(uri)) {
            return new Inferred("evidence_create", "evidence", null, true);
        }
        if ("DELETE".equals(method) && uri.startsWith("/api/evidence/")) {
            return new Inferred("evidence_delete", "evidence", uri.substring("/api/evidence/".length()), true);
        }
        if (uri.startsWith("/api/reports/compliance.")) {
            return new Inferred("report_export", "report", uri.substring("/api/reports/".length()), true);
        }
        if ((m = REPORT_SNAPSHOT_EXPORT.matcher(uri)).matches()) {
            return new Inferred("report_snapshot_export", "report_snapshot", m.group(1), true);
        }
        if ((m = SCAP_EVIDENCE.matcher(uri)).matches()) {
            return new Inferred("scap_export", "scap_task", m.group(1) + ":" + m.group(2), true);
        }
        if ((m = SCAP_PKG_DOWNLOAD.matcher(uri)).matches()) {
            return new Inferred("scap_package_download", "scap_package", m.group(1), true);
        }
        if ((m = SCAP_TASK_CONTENT.matcher(uri)).matches()) {
            return new Inferred("scap_package_download", "scap_task", m.group(1), true);
        }
        if ("POST".equals(method) && "/api/logs/export".equals(uri)) {
            return new Inferred("log_export", "log", null, true);
        }
        if ("GET".equals(method) && "/api/logs".equals(uri)) {
            return new Inferred("log_search", "log", null, false);
        }
        if ((m = LOG_DETAIL.matcher(uri)).matches()) {
            return new Inferred("log_detail", "log", m.group(1), true);
        }
        if ((m = ADVISORY_RAW.matcher(uri)).matches()) {
            return new Inferred("advisory_raw_read", "advisory", m.group(1) + ":" + m.group(2), true);
        }
        if ("PUT".equals(method) && (m = PROTECT_RULE.matcher(uri)).matches()) {
            return new Inferred("protect_rule_update", "rule", m.group(1), true);
        }
        if ("POST".equals(method) && "/api/protect/actions".equals(uri)) {
            return new Inferred("protect_action", "agent", null, true);
        }
        if ("POST".equals(method) && "/api/auth/sessions/revoke-all".equals(uri)) {
            return new Inferred("jwt_sessions_revoke_all", "auth", "all", true);
        }
        if ("POST".equals(method) && (m = ENROLL_TOKEN_REVOKE.matcher(uri)).matches()) {
            return new Inferred("enroll_token_revoke", "enroll_token", m.group(1), true);
        }
        if ("POST".equals(method) && (m = HOST_CERT_ROTATE.matcher(uri)).matches()) {
            return new Inferred("agent_cert_rotate", "agent", m.group(1), true);
        }
        if ("POST".equals(method) && (m = HOST_OP.matcher(uri)).matches()) {
            String op = m.group(2);
            String action = switch (op) {
                case "isolate" -> "host_isolate";
                case "unisolate" -> "host_unisolate";
                case "uninstall-token" -> "uninstall_token_arm";
                case "revoke" -> "agent_identity_revoke";
                case "re-enroll-token" -> "agent_recovery_token_create";
                default -> "host_collect_now";
            };
            return new Inferred(action, "agent", m.group(1), !"collect".equals(op));
        }
        if ("POST".equals(method) && "/api/hosts/enroll-token".equals(uri)) {
            return new Inferred("enroll_token_create", "enroll_token", null, true);
        }
        if ((m = ALERT_HANDLE.matcher(uri)).matches()) {
            return new Inferred("alert_handle", "alert", m.group(1), false);
        }
        if ("POST".equals(method) && "/api/upgrade/dispatch".equals(uri)) {
            return new Inferred("upgrade_dispatch", "upgrade_package", null, true);
        }
        if ("POST".equals(method) && "/api/upgrade/packages".equals(uri)) {
            return new Inferred("upgrade_upload", "upgrade_package", null, true);
        }
        if ("POST".equals(method) && ("/api/virus/findings/actions".equals(uri) || "/api/virus/actions".equals(uri))) {
            return new Inferred("virus_action", "virus", null, true);
        }
        if ("POST".equals(method) && uri.startsWith("/api/fix/tasks") && !uri.contains("/approve") && !uri.contains("/cancel")) {
            return new Inferred("fix_task_create", "fix_task", null, true);
        }
        if ("POST".equals(method) && (m = FIX_TASK_OP.matcher(uri)).matches()) {
            return new Inferred("approve".equals(m.group(2)) ? "fix_task_approve" : "fix_task_cancel",
                    "fix_task", m.group(1), true);
        }
        if ("POST".equals(method) && "/api/notify/channels".equals(uri)) {
            return new Inferred("notify_channel_create", "notify_channel", null, true);
        }
        if ("PUT".equals(method) && (m = NOTIFY_CHANNEL_ID.matcher(uri)).matches()) {
            return new Inferred("notify_channel_update", "notify_channel", m.group(1), true);
        }
        if ("DELETE".equals(method) && (m = NOTIFY_CHANNEL_ID.matcher(uri)).matches()) {
            return new Inferred("notify_channel_delete", "notify_channel", m.group(1), true);
        }
        if ("POST".equals(method) && (m = NOTIFY_CHANNEL_TEST.matcher(uri)).matches()) {
            return new Inferred("notify_channel_test", "notify_channel", m.group(1), true);
        }
        if ("POST".equals(method) && (m = NOTIFY_DELIVERY_RETRY.matcher(uri)).matches()) {
            return new Inferred("notify_delivery_retry", "notify_delivery", m.group(1), true);
        }
        if ("POST".equals(method) && "/api/libraries/selection/decision".equals(uri)) {
            return new Inferred("source_policy_update", "library_selection", null, true);
        }
        if ((m = SOURCE_POLICY.matcher(uri)).matches()) {
            return new Inferred("source_policy_update", "library_source", m.group(1), true);
        }
        if ((m = CVE_DECISION.matcher(uri)).matches()) {
            return new Inferred("cve_decision", "cve", m.group(1) + ":" + m.group(2), true);
        }
        if ("POST".equals(method) && "/api/users".equals(uri)) {
            return new Inferred("user_create", "user", null, true);
        }
        if ("PUT".equals(method) && uri.startsWith("/api/users/")) {
            return new Inferred("user_update", "user", uri.substring("/api/users/".length()), true);
        }
        return new Inferred(null, null, null, false);
    }

    private String clientIp(HttpServletRequest request) {
        String fwd = request.getHeader("X-Forwarded-For");
        return fwd != null && !fwd.isBlank() ? fwd.split(",")[0].trim() : request.getRemoteAddr();
    }
}
