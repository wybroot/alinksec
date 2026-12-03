package com.alinksec.service.audit;

/**
 * Thrown when persistence of a mandatory critical audit event fails, allowing
 * transactional or gatekeeping callers to block the guarded business action.
 */
public class AuditPersistenceException extends RuntimeException {

    public AuditPersistenceException(String message) {
        super(message);
    }

    public AuditPersistenceException(String message, Throwable cause) {
        super(message, cause);
    }
}
