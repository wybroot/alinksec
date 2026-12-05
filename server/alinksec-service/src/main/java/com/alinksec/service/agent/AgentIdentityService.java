package com.alinksec.service.agent;

import com.alinksec.proto.CmdAgentControl;
import com.alinksec.proto.Command;
import com.alinksec.service.cert.CertService;
import com.alinksec.service.command.CommandService;
import com.alinksec.service.config.DatabaseDialect;
import com.alinksec.service.enroll.EnrollTokenService;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * BKL-031：统一管理 Agent 身份、证书序列号绑定、在线 CSR 换证、吊销与存量主机恢复。
 */
@Service
public class AgentIdentityService {

    public enum AuthDecision { AUTHORIZED, PROMOTED, REJECTED }

    public record AuthOutcome(AuthDecision decision, String reason) {}

    public record RotationReceipt(String rotationId, String commandId, long deadlineMs) {}

    private final JdbcTemplate jdbc;
    private final CommandService commandService;
    private final EnrollTokenService enrollTokenService;
    private final CertService certService;

    public AgentIdentityService(JdbcTemplate jdbc, CommandService commandService,
                                EnrollTokenService enrollTokenService, CertService certService) {
        this.jdbc = jdbc;
        this.commandService = commandService;
        this.enrollTokenService = enrollTokenService;
        this.certService = certService;
    }

    /**
     * 校验主通道 mTLS 证书序列号与 Agent 身份状态：
     * - 仅当前激活序列号或待激活换证序列号（首次连接即原位晋升并淘汰旧证书）允许建流；
     * - 禁用、删除或已吊销/淘汰序列号一律拒绝。
     */
    @Transactional
    public AuthOutcome authorizeChannelCertificate(String agentId, String presentedSerial) {
        String serial = CertService.normalizeSerial(presentedSerial);
        if (agentId == null || agentId.isBlank() || serial.isEmpty()) {
            return new AuthOutcome(AuthDecision.REJECTED, "missing_certificate_identity");
        }
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT status, deleted, cert_serial, pending_cert_serial
                FROM t_agent
                WHERE agent_id = ?
                """, agentId);
        if (rows.isEmpty()) {
            return new AuthOutcome(AuthDecision.REJECTED, "agent_not_found");
        }
        Map<String, Object> agent = rows.get(0);
        int status = ((Number) agent.get("status")).intValue();
        boolean deleted = DatabaseDialect.readBoolean(agent.get("deleted"));
        if (deleted || status == AgentEntity.STATUS_DISABLED || status == AgentEntity.STATUS_DELETED) {
            return new AuthOutcome(AuthDecision.REJECTED, "agent_disabled_or_deleted");
        }

        long now = System.currentTimeMillis();
        String activeSerial = CertService.normalizeSerial((String) agent.get("cert_serial"));
        String pendingSerial = CertService.normalizeSerial((String) agent.get("pending_cert_serial"));

        if (!activeSerial.isEmpty() && activeSerial.equals(serial)) {
            List<Map<String, Object>> certRows = jdbc.queryForList(
                    "SELECT status, activated_at_ms FROM t_agent_cert WHERE cert_serial = ? AND agent_id = ?",
                    serial, agentId);
            if (!certRows.isEmpty()) {
                String certStatus = String.valueOf(certRows.get(0).get("status"));
                if ("revoked".equals(certStatus) || "superseded".equals(certStatus)) {
                    return new AuthOutcome(AuthDecision.REJECTED, "certificate_" + certStatus);
                }
                if (certRows.get(0).get("activated_at_ms") == null) {
                    jdbc.update("UPDATE t_agent_cert SET activated_at_ms = ? WHERE cert_serial = ? AND activated_at_ms IS NULL",
                            now, serial);
                }
            }
            jdbc.update("UPDATE t_enroll_nonce SET finalized = TRUE WHERE agent_id = ? AND finalized = FALSE", agentId);
            return new AuthOutcome(AuthDecision.AUTHORIZED, "active_serial_verified");
        }

        if (!pendingSerial.isEmpty() && pendingSerial.equals(serial)) {
            List<Map<String, Object>> pendingRows = jdbc.queryForList(
                    "SELECT status, expires_at_ms FROM t_agent_cert WHERE cert_serial = ? AND agent_id = ?",
                    serial, agentId);
            if (pendingRows.isEmpty() || !"pending_activation".equals(pendingRows.get(0).get("status"))) {
                return new AuthOutcome(AuthDecision.REJECTED, "pending_certificate_not_ready");
            }
            long expiresAtMs = pendingRows.get(0).get("expires_at_ms") instanceof Number n ? n.longValue() : 0L;
            if (!activeSerial.isEmpty()) {
                jdbc.update("""
                        UPDATE t_agent_cert
                        SET status = 'superseded', revoked_at_ms = ?, revoke_reason = 'rotated'
                        WHERE cert_serial = ? AND agent_id = ? AND status = 'active'
                        """, now, activeSerial, agentId);
            }
            jdbc.update("""
                    UPDATE t_agent_cert
                    SET status = 'active', activated_at_ms = ?
                    WHERE cert_serial = ? AND agent_id = ?
                    """, now, serial, agentId);
            jdbc.update("""
                    UPDATE t_agent
                    SET cert_serial = ?, pending_cert_serial = NULL, cert_expires_at = ?,
                        cert_rotated_at = ?, updated_at = CURRENT_TIMESTAMP
                    WHERE agent_id = ?
                    """, serial, expiresAtMs > 0 ? expiresAtMs : null, now, agentId);
            jdbc.update("UPDATE t_enroll_nonce SET finalized = TRUE WHERE agent_id = ? AND finalized = FALSE", agentId);
            return new AuthOutcome(AuthDecision.PROMOTED, "rotated_serial_activated");
        }

        return new AuthOutcome(AuthDecision.REJECTED, "cert_serial_revoked_or_mismatch");
    }

    /** 流内持续核验：确保已建流连接未因后续吊销、禁用或换证晋升而失效。 */
    public boolean isStreamCertificateStillValid(String agentId, String presentedSerial) {
        String serial = CertService.normalizeSerial(presentedSerial);
        if (agentId == null || agentId.isBlank() || serial.isEmpty()) {
            return false;
        }
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT status, deleted, cert_serial
                FROM t_agent
                WHERE agent_id = ?
                """, agentId);
        if (rows.isEmpty()) {
            return false;
        }
        Map<String, Object> row = rows.get(0);
        int status = ((Number) row.get("status")).intValue();
        boolean deleted = DatabaseDialect.readBoolean(row.get("deleted"));
        String activeSerial = CertService.normalizeSerial((String) row.get("cert_serial"));
        return !deleted
                && status != AgentEntity.STATUS_DISABLED
                && status != AgentEntity.STATUS_DELETED
                && serial.equals(activeSerial);
    }

    /** 发起在线 CSR 换证：校验身份契约并下发 CmdAgentControl.ROTATE_CERT。 */
    @Transactional
    public RotationReceipt requestCertRotation(String agentId, Long actorUid, int validMinutes, String reason) {
        if (validMinutes < 5 || validMinutes > 1440) {
            throw new IllegalArgumentException("换证有效期必须在 5 到 1440 分钟之间");
        }
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT status, deleted, identity_contract
                FROM t_agent WHERE agent_id = ?
                """, agentId);
        if (rows.isEmpty()) {
            throw new IllegalArgumentException("Agent 不存在");
        }
        Map<String, Object> agent = rows.get(0);
        int status = ((Number) agent.get("status")).intValue();
        boolean deleted = DatabaseDialect.readBoolean(agent.get("deleted"));
        if (deleted || status == AgentEntity.STATUS_DISABLED || status == AgentEntity.STATUS_DELETED) {
            throw new IllegalArgumentException("Agent 已禁用或删除，请使用恢复注册码重新接入");
        }
        int contract = agent.get("identity_contract") instanceof Number n ? n.intValue() : 0;
        if (contract != 1) {
            throw new IllegalArgumentException("当前 Agent 不支持在线换证契约，请升级 Agent 或使用恢复注册码");
        }

        long now = System.currentTimeMillis();
        long deadlineMs = now + validMinutes * 60_000L;
        String rotationId = UUID.randomUUID().toString();

        jdbc.update("""
                UPDATE t_agent_cert
                SET status = 'revoked', revoked_at_ms = ?, revoke_reason = 'rotation_superseded'
                WHERE agent_id = ? AND status IN ('rotation_requested', 'pending_activation')
                """, now, agentId);
        jdbc.update("UPDATE t_agent SET pending_cert_serial = NULL WHERE agent_id = ?", agentId);

        CmdAgentControl ctrl = CmdAgentControl.newBuilder()
                .setAction(CmdAgentControl.Action.ROTATE_CERT)
                .setRotationId(rotationId)
                .setDispatchDeadlineUnixMs(deadlineMs)
                .build();
        String cmdId = commandService.dispatch(agentId, Command.newBuilder().setAgentControl(ctrl), actorUid);

        String trackingSerial = "pending:" + rotationId;
        String cleanReason = sanitizeReason(reason, "manual_rotation");
        jdbc.update("""
                INSERT INTO t_agent_cert (
                    cert_serial, agent_id, status, rotation_id, command_id, issued_by,
                    issued_at_ms, expires_at_ms, revoke_reason, deadline_at_ms
                ) VALUES (?, ?, 'rotation_requested', ?, ?, ?, ?, 0, ?, ?)
                """, trackingSerial, agentId, rotationId, cmdId, actorUid, now, cleanReason, deadlineMs);

        return new RotationReceipt(rotationId, cmdId, deadlineMs);
    }

    /** 立即吊销 Agent 身份及当前证书，并在事务提交后踢断活动连接（审计回滚时不触发）。 */
    @Transactional
    public void revokeAgent(String agentId, Long actorUid, String reason, Runnable onAfterCommit) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT status, deleted FROM t_agent WHERE agent_id = ?", agentId);
        if (rows.isEmpty() || DatabaseDialect.readBoolean(rows.get(0).get("deleted"))
                || ((Number) rows.get(0).get("status")).intValue() == AgentEntity.STATUS_DELETED) {
            throw new IllegalArgumentException("Agent 不存在或已删除");
        }
        long now = System.currentTimeMillis();
        String cleanReason = sanitizeReason(reason, "manual_revoked");
        jdbc.update("""
                UPDATE t_agent
                SET status = ?, pending_cert_serial = NULL, revoked_at = ?, revoke_reason = ?, updated_at = CURRENT_TIMESTAMP
                WHERE agent_id = ? AND deleted = FALSE AND status <> ?
                """, AgentEntity.STATUS_DISABLED, now, cleanReason, agentId, AgentEntity.STATUS_DELETED);
        jdbc.update("""
                UPDATE t_agent_cert
                SET status = 'revoked', revoked_at_ms = ?, revoke_reason = ?
                WHERE agent_id = ? AND status IN ('active', 'pending_activation', 'rotation_requested')
                """, now, cleanReason, agentId);
        jdbc.update("UPDATE t_enroll_nonce SET finalized = TRUE WHERE agent_id = ? AND finalized = FALSE", agentId);

        if (onAfterCommit != null) {
            if (TransactionSynchronizationManager.isSynchronizationActive()) {
                TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                    @Override
                    public void afterCommit() {
                        onAfterCommit.run();
                    }
                });
            } else {
                onAfterCommit.run();
            }
        }
    }

    /** 为存量主机签发绑定 agent_id 的恢复注册码（可用于被吊销或证书损坏主机恢复）。 */
    @Transactional
    public String issueRecoveryToken(String agentId, Long actorUid, int validHours, String reason) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT status, deleted FROM t_agent WHERE agent_id = ?", agentId);
        if (rows.isEmpty() || DatabaseDialect.readBoolean(rows.get(0).get("deleted"))
                || ((Number) rows.get(0).get("status")).intValue() == AgentEntity.STATUS_DELETED) {
            throw new IllegalArgumentException("Agent 不存在或已删除");
        }
        return enrollTokenService.createRecoveryToken(actorUid, agentId, validHours, reason);
    }

    /** 读取主机身份、证书序列号历史与平台 CA 轮换状态（仅非敏感元数据）。 */
    public Map<String, Object> identityDetail(String agentId) {
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT agent_id, hostname, status, deleted, machine_id, identity_contract,
                       cert_serial, pending_cert_serial, cert_expires_at, cert_rotated_at,
                       revoked_at, revoke_reason, last_heartbeat
                FROM t_agent WHERE agent_id = ? AND status <> ?
                """, agentId, AgentEntity.STATUS_DELETED);
        if (rows.isEmpty()) {
            return null;
        }
        Map<String, Object> detail = new LinkedHashMap<>(rows.get(0));
        List<Map<String, Object>> certs = jdbc.queryForList("""
                SELECT cert_serial, status, rotation_id, command_id, issued_by,
                       issued_at_ms, expires_at_ms, activated_at_ms, revoked_at_ms,
                       revoke_reason, deadline_at_ms
                FROM t_agent_cert
                WHERE agent_id = ?
                ORDER BY issued_at_ms DESC, cert_serial DESC
                LIMIT 20
                """, agentId);
        detail.put("certificates", certs);
        detail.put("ca", certService.caStatus());
        return detail;
    }

    private static String sanitizeReason(String reason, String fallback) {
        if (reason == null || reason.isBlank()) {
            return fallback;
        }
        String trimmed = reason.trim().replaceAll("[\\r\\n\\t]+", " ");
        return trimmed.length() > 255 ? trimmed.substring(0, 255) : trimmed;
    }
}
