package com.alinksec.service.enroll;

import com.alinksec.common.error.ApiException;
import com.alinksec.common.error.ErrorCode;
import com.alinksec.proto.EnrollRequest;
import com.alinksec.proto.EnrollResponse;
import com.alinksec.proto.RenewCertRequest;
import com.alinksec.proto.RenewCertResponse;
import com.alinksec.service.agent.AgentEntity;
import com.alinksec.service.agent.AgentRepository;
import com.alinksec.service.cert.CertService;
import com.alinksec.service.config.DatabaseDialect;
import com.google.protobuf.ByteString;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.regex.Pattern;

/**
 * Agent 注册与在线换证（通信协议 §6 & BKL-031）：
 * - 注册强制 nonce 防重放（允许未建流且在重传窗口内的安全响应丢失重试，最多 3 次）；
 * - 支持绑定 agent_id 的存量主机恢复注册；
 * - 签发客户端证书与过渡 CA 链并写入 t_agent_cert。
 */
@Service
public class EnrollService {

    private static final Logger log = LoggerFactory.getLogger(EnrollService.class);
    private static final Pattern VALID_NONCE = Pattern.compile("[A-Za-z0-9_.:-]{4,128}");
    private static final long ENROLL_RETRY_WINDOW_MS = 24L * 3600 * 1000;
    private static final int MAX_ENROLL_RETRIES = 3;

    private final EnrollTokenService tokenService;
    private final AgentRepository agentRepository;
    private final CertService certService;
    private final JdbcTemplate jdbc;
    private volatile Consumer<String> sessionEvictionHook;

    @Autowired
    public EnrollService(EnrollTokenService tokenService, AgentRepository agentRepository,
                         CertService certService, JdbcTemplate jdbc) {
        this.tokenService = tokenService;
        this.agentRepository = agentRepository;
        this.certService = certService;
        this.jdbc = jdbc;
    }

    public void setSessionEvictionHook(Consumer<String> sessionEvictionHook) {
        this.sessionEvictionHook = sessionEvictionHook;
    }

    @Transactional
    public EnrollResponse enroll(EnrollRequest request) {
        if (request.getEnrollToken().isBlank() || !request.hasHost()) {
            throw new ApiException(ErrorCode.INVALID_ARGUMENT);
        }
        String nonce = request.getNonce();
        if (nonce == null || !VALID_NONCE.matcher(nonce).matches()) {
            throw new ApiException(ErrorCode.ENROLL_NONCE_INVALID);
        }

        var host = request.getHost();
        String machineId = host.getMachineId().isBlank() ? null : host.getMachineId();
        String tokenHash = sha256Hex(request.getEnrollToken());
        long now = System.currentTimeMillis();

        List<Map<String, Object>> existingNonces = jdbc.queryForList("""
                SELECT token_hash, machine_id, agent_id, retry_count, finalized, expires_at_ms
                FROM t_enroll_nonce
                WHERE nonce = ?
                """, nonce);
        if (!existingNonces.isEmpty()) {
            return handleEnrollRetry(existingNonces.get(0), nonce, tokenHash, machineId, request.getEnrollToken(), now);
        }

        EnrollTokenService.TokenRecord token = tokenService.consumeForEnroll(request.getEnrollToken());
        if (token.targetAgentId() != null && !token.targetAgentId().isBlank()) {
            return handleRecoveryEnroll(token, host, machineId, nonce, tokenHash, now);
        }

        if (machineId != null && agentRepository.findByMachineId(machineId).isPresent()) {
            log.warn("重复注册拒绝: machine_id={} hostname={}", machineId, host.getHostname());
            throw new ApiException(ErrorCode.MACHINE_ALREADY_ENROLLED);
        }

        String agentId = UUID.randomUUID().toString();
        CertService.IssuedCert cert = issueCert(agentId);
        String primaryIp = host.getIpListList().isEmpty() ? null : host.getIpList(0);
        agentRepository.insert(new AgentEntity(
                null, agentId, host.getHostname(), primaryIp, (short) host.getOsType().getNumber(),
                host.getOsVersion(), host.getKernel(), host.getArch(), host.getAgentVersion(),
                machineId, token.groupId(), AgentEntity.STATUS_PENDING, true, null,
                cert.serial(), null, null, null));
        agentRepository.updateCertificateMetadata(agentId, cert.serial(),
                cert.expiresAtMs() > 0 ? cert.expiresAtMs() : null);
        insertActiveCert(agentId, cert, now, null, "enroll");
        insertNonce(nonce, tokenHash, machineId, agentId, now, now + ENROLL_RETRY_WINDOW_MS, false);

        log.info("Agent 注册成功: agent_id={} hostname={} ip={} os={} cert_serial={}",
                agentId, host.getHostname(), primaryIp, host.getOsType(), cert.serial());

        return buildEnrollResponse(agentId, cert);
    }

    @Transactional
    public RenewCertResponse renewCert(String authenticatedAgentId, String presentedCertSerial, RenewCertRequest request) {
        String agentId = request.getAgentId();
        String rotationId = request.getRotationId();
        String nonce = request.getNonce();
        String serial = CertService.normalizeSerial(presentedCertSerial);
        if (authenticatedAgentId == null || authenticatedAgentId.isBlank()
                || !authenticatedAgentId.equals(agentId)
                || serial.isEmpty()) {
            throw new ApiException(ErrorCode.CERT_AGENT_MISMATCH);
        }
        if (rotationId == null || rotationId.isBlank() || rotationId.length() > 64) {
            throw new ApiException(ErrorCode.CERT_ROTATION_INVALID);
        }
        if (nonce == null || !VALID_NONCE.matcher(nonce).matches()) {
            throw new ApiException(ErrorCode.ENROLL_NONCE_INVALID);
        }

        List<Map<String, Object>> agents = jdbc.queryForList("""
                SELECT status, deleted, cert_serial
                FROM t_agent WHERE agent_id = ?
                """, agentId);
        if (agents.isEmpty()) {
            throw new ApiException(ErrorCode.AGENT_NOT_FOUND);
        }
        Map<String, Object> agent = agents.get(0);
        int status = ((Number) agent.get("status")).intValue();
        boolean deleted = DatabaseDialect.readBoolean(agent.get("deleted"));
        if (deleted || status == AgentEntity.STATUS_DISABLED || status == AgentEntity.STATUS_DELETED) {
            throw new ApiException(ErrorCode.AGENT_DISABLED);
        }
        String currentSerial = CertService.normalizeSerial((String) agent.get("cert_serial"));
        if (currentSerial.isEmpty() || !currentSerial.equals(serial)) {
            throw new ApiException(ErrorCode.CERT_REVOKED);
        }

        long now = System.currentTimeMillis();
        List<Map<String, Object>> requests = jdbc.queryForList("""
                SELECT cert_serial, deadline_at_ms
                FROM t_agent_cert
                WHERE agent_id = ? AND rotation_id = ? AND status = 'rotation_requested'
                """, agentId, rotationId);
        if (requests.isEmpty()) {
            throw new ApiException(ErrorCode.CERT_ROTATION_INVALID);
        }
        Map<String, Object> pendingReq = requests.get(0);
        long deadlineMs = pendingReq.get("deadline_at_ms") instanceof Number n ? n.longValue() : 0L;
        if (deadlineMs <= 0 || now >= deadlineMs) {
            throw new ApiException(ErrorCode.CERT_ROTATION_INVALID, "换证指令已过期");
        }

        String replayKey = "renew:" + sha256Hex(agentId + "\0" + nonce);
        try {
            insertNonce(replayKey, sha256Hex(rotationId), null, agentId, now, Math.max(deadlineMs, now + 3600_000L), true);
        } catch (DataIntegrityViolationException duplicate) {
            throw new ApiException(ErrorCode.ENROLL_NONCE_INVALID);
        }

        CertService.IssuedCert newCert;
        try {
            newCert = certService.issueClientCertFromCsr(agentId, request.getCsrPem().toByteArray());
        } catch (IllegalArgumentException invalidCsr) {
            throw new ApiException(ErrorCode.INVALID_ARGUMENT, invalidCsr.getMessage());
        } catch (Exception e) {
            throw new ApiException(ErrorCode.INTERNAL_ERROR, "签发换证证书失败");
        }

        jdbc.update("""
                UPDATE t_agent_cert
                SET status = 'fulfilled'
                WHERE cert_serial = ? AND agent_id = ? AND status = 'rotation_requested'
                """, pendingReq.get("cert_serial"), agentId);
        jdbc.update("""
                INSERT INTO t_agent_cert (
                    cert_serial, agent_id, status, rotation_id, issued_at_ms, expires_at_ms
                ) VALUES (?, ?, 'pending_activation', ?, ?, ?)
                """, newCert.serial(), agentId, rotationId, now, newCert.expiresAtMs());
        jdbc.update("UPDATE t_agent SET pending_cert_serial = ?, updated_at = CURRENT_TIMESTAMP WHERE agent_id = ?",
                newCert.serial(), agentId);

        log.info("Agent 在线换证已签发待激活证书: agent_id={} rotation_id={} new_serial={}",
                agentId, rotationId, newCert.serial());

        return RenewCertResponse.newBuilder()
                .setAgentId(agentId)
                .setClientCert(ByteString.copyFromUtf8(newCert.certPem()))
                .setCaCert(certService.trustedCaBundlePem())
                .setCertSerial(newCert.serial())
                .setExpiresAtMs(newCert.expiresAtMs())
                .build();
    }

    private EnrollResponse handleEnrollRetry(Map<String, Object> row, String nonce, String tokenHash,
                                             String machineId, String rawToken, long now) {
        boolean finalized = DatabaseDialect.readBoolean(row.get("finalized"));
        long expiresAt = ((Number) row.get("expires_at_ms")).longValue();
        int retryCount = ((Number) row.get("retry_count")).intValue();
        String expectedTokenHash = (String) row.get("token_hash");
        String expectedMachineId = (String) row.get("machine_id");
        String agentId = (String) row.get("agent_id");

        if (finalized || expiresAt <= now || retryCount >= MAX_ENROLL_RETRIES
                || !tokenHash.equals(expectedTokenHash)
                || !Objects.equals(machineId, expectedMachineId)
                || !tokenService.isValidForRetry(rawToken)) {
            throw new ApiException(ErrorCode.ENROLL_NONCE_INVALID);
        }

        List<Map<String, Object>> agents = jdbc.queryForList("""
                SELECT status, deleted, last_heartbeat
                FROM t_agent WHERE agent_id = ?
                """, agentId);
        if (agents.isEmpty()) {
            throw new ApiException(ErrorCode.ENROLL_NONCE_INVALID);
        }
        Map<String, Object> agent = agents.get(0);
        int status = ((Number) agent.get("status")).intValue();
        boolean deleted = DatabaseDialect.readBoolean(agent.get("deleted"));
        if (deleted || status != AgentEntity.STATUS_PENDING || agent.get("last_heartbeat") != null) {
            throw new ApiException(ErrorCode.ENROLL_NONCE_INVALID);
        }

        jdbc.update("""
                UPDATE t_agent_cert
                SET status = 'revoked', revoked_at_ms = ?, revoke_reason = 'enroll_retry_superseded'
                WHERE agent_id = ? AND status IN ('active', 'pending_activation')
                """, now, agentId);

        CertService.IssuedCert cert = issueCert(agentId);
        agentRepository.updateCertificateMetadata(agentId, cert.serial(),
                cert.expiresAtMs() > 0 ? cert.expiresAtMs() : null);
        insertActiveCert(agentId, cert, now, null, "enroll_retry");

        int bumped = jdbc.update("""
                UPDATE t_enroll_nonce
                SET retry_count = retry_count + 1
                WHERE nonce = ? AND retry_count < ? AND finalized = FALSE
                """, nonce, MAX_ENROLL_RETRIES);
        if (bumped != 1) {
            throw new ApiException(ErrorCode.ENROLL_NONCE_INVALID);
        }

        log.info("Agent 注册响应丢失重试签发新证书: agent_id={} cert_serial={} retry={}",
                agentId, cert.serial(), retryCount + 1);
        return buildEnrollResponse(agentId, cert);
    }

    private EnrollResponse handleRecoveryEnroll(EnrollTokenService.TokenRecord token,
                                                com.alinksec.proto.HostInfo host,
                                                String machineId, String nonce, String tokenHash, long now) {
        String targetAgentId = token.targetAgentId();
        List<Map<String, Object>> targets = jdbc.queryForList(
                "SELECT status, deleted, machine_id FROM t_agent WHERE agent_id = ?", targetAgentId);
        if (targets.isEmpty() || DatabaseDialect.readBoolean(targets.get(0).get("deleted"))
                || ((Number) targets.get(0).get("status")).intValue() == AgentEntity.STATUS_DELETED) {
            throw new ApiException(ErrorCode.AGENT_NOT_FOUND);
        }
        String existingMachineId = (String) targets.get(0).get("machine_id");
        if (machineId != null) {
            var owner = agentRepository.findByMachineId(machineId);
            if (owner.isPresent() && !targetAgentId.equals(owner.get().agentId())) {
                throw new ApiException(ErrorCode.MACHINE_ALREADY_ENROLLED);
            }
            if (existingMachineId != null && !existingMachineId.isBlank() && !existingMachineId.equals(machineId)) {
                throw new ApiException(ErrorCode.MACHINE_ALREADY_ENROLLED);
            }
        }

        jdbc.update("""
                UPDATE t_agent_cert
                SET status = 'revoked', revoked_at_ms = ?, revoke_reason = 'host_recovery_reenroll'
                WHERE agent_id = ? AND status IN ('active', 'pending_activation', 'rotation_requested')
                """, now, targetAgentId);
        jdbc.update("UPDATE t_enroll_nonce SET finalized = TRUE WHERE agent_id = ? AND finalized = FALSE", targetAgentId);

        CertService.IssuedCert cert = issueCert(targetAgentId);
        String primaryIp = host.getIpListList().isEmpty() ? null : host.getIpList(0);
        String effectiveMachineId = (existingMachineId != null && !existingMachineId.isBlank()) ? existingMachineId : machineId;
        jdbc.update("""
                UPDATE t_agent
                SET hostname = ?, ip = ?, os_type = ?, os_version = ?, kernel = ?, arch = ?,
                    agent_version = ?, machine_id = ?, status = ?, cert_serial = ?,
                    pending_cert_serial = NULL, cert_expires_at = ?, cert_rotated_at = ?,
                    revoked_at = NULL, revoke_reason = NULL, last_heartbeat = NULL,
                    updated_at = CURRENT_TIMESTAMP
                WHERE agent_id = ?
                """,
                host.getHostname(), primaryIp, (short) host.getOsType().getNumber(),
                host.getOsVersion(), host.getKernel(), host.getArch(),
                host.getAgentVersion(), effectiveMachineId, AgentEntity.STATUS_PENDING, cert.serial(),
                cert.expiresAtMs() > 0 ? cert.expiresAtMs() : null, now, targetAgentId);
        insertActiveCert(targetAgentId, cert, now, token.createdBy(), "host_recovery_reenroll");
        insertNonce(nonce, tokenHash, machineId, targetAgentId, now, now + ENROLL_RETRY_WINDOW_MS, false);

        Consumer<String> hook = sessionEvictionHook;
        if (hook != null) {
            if (TransactionSynchronizationManager.isSynchronizationActive()) {
                TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                    @Override
                    public void afterCommit() {
                        hook.accept(targetAgentId);
                    }
                });
            } else {
                hook.accept(targetAgentId);
            }
        }

        log.info("存量主机恢复重注册成功: agent_id={} cert_serial={}", targetAgentId, cert.serial());
        return buildEnrollResponse(targetAgentId, cert);
    }

    private CertService.IssuedCert issueCert(String agentId) {
        try {
            return certService.issueClientCert(agentId);
        } catch (Exception e) {
            throw new ApiException(ErrorCode.INTERNAL_ERROR, "签发证书失败");
        }
    }

    private void insertActiveCert(String agentId, CertService.IssuedCert cert, long now, Long issuedBy, String reason) {
        jdbc.update("""
                INSERT INTO t_agent_cert (
                    cert_serial, agent_id, status, issued_by, issued_at_ms, expires_at_ms, revoke_reason
                ) VALUES (?, ?, 'active', ?, ?, ?, ?)
                """, cert.serial(), agentId, issuedBy, now, cert.expiresAtMs(), reason);
    }

    private void insertNonce(String nonce, String tokenHash, String machineId, String agentId,
                             long createdAtMs, long expiresAtMs, boolean finalized) {
        jdbc.update("""
                INSERT INTO t_enroll_nonce (
                    nonce, token_hash, machine_id, agent_id, retry_count, finalized, created_at_ms, expires_at_ms
                ) VALUES (?, ?, ?, ?, 0, ?, ?, ?)
                """, nonce, tokenHash, machineId, agentId, finalized, createdAtMs, expiresAtMs);
    }

    private EnrollResponse buildEnrollResponse(String agentId, CertService.IssuedCert cert) {
        return EnrollResponse.newBuilder()
                .setAgentId(agentId)
                .setClientCert(ByteString.copyFromUtf8(cert.certPem()))
                .setClientKey(ByteString.copyFromUtf8(cert.keyPem()))
                .setCaCert(certService.trustedCaBundlePem())
                .setCertSerial(cert.serial())
                .setExpiresAtMs(cert.expiresAtMs())
                .build();
    }

    static String sha256Hex(String input) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(input.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
