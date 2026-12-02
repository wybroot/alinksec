package com.alinksec.service.audit;

/**
 * Structured audit record written to {@code t_audit_log}.
 * Never holds raw request bodies, passwords, tokens, or secrets.
 */
public record AuditEntry(
        Long uid,
        String username,
        String method,
        String path,
        String sourceIp,
        int status,
        int costMs,
        String action,
        String targetType,
        String targetId,
        String commandId,
        Boolean businessOk,
        Integer errorCode,
        boolean critical,
        String detailSummary
) {

    public AuditEntry {
        username = sanitize(username, 64);
        method = sanitize(method, 16);
        if (method == null || method.isBlank()) {
            method = "POST";
        }
        path = sanitize(path, 200);
        if (path == null || path.isBlank()) {
            path = "/";
        }
        sourceIp = sanitize(sourceIp, 64);
        action = sanitize(action, 64);
        targetType = sanitize(targetType, 32);
        targetId = sanitize(targetId, 128);
        commandId = sanitize(commandId, 64);
        detailSummary = sanitize(detailSummary, 256);
    }

    public static AuditEntry basic(Long uid, String username, String method, String path,
                                   String sourceIp, int status, int costMs) {
        return new AuditEntry(uid, username, method, path, sourceIp, status, costMs,
                null, null, null, null, status < 400, null, false, null);
    }

    public AuditEntry withCritical(boolean value) {
        return value == critical
                ? this
                : new AuditEntry(uid, username, method, path, sourceIp, status, costMs,
                action, targetType, targetId, commandId, businessOk, errorCode, value, detailSummary);
    }

    public static String sanitize(String raw, int maxLen) {
        if (raw == null) {
            return null;
        }
        StringBuilder sb = new StringBuilder(Math.min(raw.length(), maxLen));
        for (int i = 0; i < raw.length() && sb.length() < maxLen; i++) {
            char c = raw.charAt(i);
            sb.append(Character.isISOControl(c) ? ' ' : c);
        }
        String clean = sb.toString().trim();
        return clean.isEmpty() ? null : clean;
    }
}
