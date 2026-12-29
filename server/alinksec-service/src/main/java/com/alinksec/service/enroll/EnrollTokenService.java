package com.alinksec.service.enroll;

import com.alinksec.common.error.ApiException;
import com.alinksec.common.error.ErrorCode;
import com.alinksec.service.config.DatabaseDialect;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.OffsetDateTime;
import java.time.Duration;
import java.util.List;
import java.util.Map;

/**
 * 限次注册码（t_enroll_token）：校验 + 原子核销。
 * 核销使用条件 UPDATE（status=1 且未过期且 used_count<max_uses），失败后回查定位原因。
 */
@Service
public class EnrollTokenService {

    private static final String TICKET_PREFIX = "INSTALL-";
    private final JdbcTemplate jdbc;
    private final DatabaseDialect database;

    public EnrollTokenService(JdbcTemplate jdbc, DatabaseDialect database) {
        this.jdbc = jdbc;
        this.database = database;
    }

    /** 校验并核销一次使用名额（幂等性由调用方事务保证：事务回滚则名额不消耗） */
    @Transactional
    public void consume(String token) {
        consumeForEnroll(token);
    }

    /** 校验并核销一次使用名额，同时返回该注册码绑定目标（通用或单机恢复）。 */
    @Transactional
    public TokenRecord consumeForEnroll(String token) {
        if (token.startsWith(TICKET_PREFIX)) {
            String hash = EnrollService.sha256Hex(token);
            int claimed = jdbc.update("""
                    UPDATE t_enroll_install_ticket SET redeemed=TRUE
                    WHERE ticket_hash=? AND (redeemed=FALSE OR reusable=TRUE) AND expires_at_ms>?
                    """, hash, System.currentTimeMillis());
            if (claimed != 1) throw new ApiException(ErrorCode.ENROLL_TOKEN_INVALID);
            token = jdbc.queryForObject("""
                    SELECT t.token FROM t_enroll_install_ticket i JOIN t_enroll_token t ON t.id=i.token_id
                    WHERE i.ticket_hash=? AND t.target_agent_id IS NULL
                    """, String.class, hash);
        }
        int updated = jdbc.update("""
                UPDATE t_enroll_token
                SET used_count = used_count + 1
                WHERE token = ? AND status = 1 AND expire_at > CURRENT_TIMESTAMP AND used_count < max_uses
                """, token);
        if (updated == 1) {
            return findByToken(token).orElseThrow(() -> new ApiException(ErrorCode.ENROLL_TOKEN_INVALID));
        }
        // 定位失败原因
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT status, expire_at, used_count, max_uses FROM t_enroll_token WHERE token = ?", token);
        if (rows.isEmpty()) {
            throw new ApiException(ErrorCode.ENROLL_TOKEN_INVALID);
        }
        var row = rows.get(0);
        if (((Number) row.get("status")).intValue() != 1
                || database.readOffsetDateTime(row.get("expire_at")).isBefore(OffsetDateTime.now())) {
            throw new ApiException(ErrorCode.ENROLL_TOKEN_INVALID);
        }
        throw new ApiException(ErrorCode.ENROLL_TOKEN_EXHAUSTED);
    }

    /** 检查注册码在响应丢失重试窗口内是否仍有效（未吊销、未过期），不重复扣减次数。 */
    public boolean isValidForRetry(String token) {
        if (token.startsWith(TICKET_PREFIX)) {
            // EnrollService already checked the original nonce, machine ID and ticket digest.
            return !jdbc.queryForList("""
                    SELECT 1 FROM t_enroll_install_ticket i JOIN t_enroll_token t ON t.id=i.token_id
                    WHERE i.ticket_hash=? AND i.redeemed=TRUE AND i.expires_at_ms>?
                        AND t.status=1 AND t.expire_at>CURRENT_TIMESTAMP AND t.target_agent_id IS NULL
                    """, EnrollService.sha256Hex(token), System.currentTimeMillis()).isEmpty();
        }
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT status, expire_at FROM t_enroll_token WHERE token = ?", token);
        if (rows.isEmpty()) {
            return false;
        }
        var row = rows.get(0);
        return ((Number) row.get("status")).intValue() == 1
                && !database.readOffsetDateTime(row.get("expire_at")).isBefore(OffsetDateTime.now());
    }

    public java.util.Optional<TokenRecord> findByToken(String token) {
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT id, token, target_agent_id, max_uses, used_count, status, expire_at, created_by, note, group_id
                FROM t_enroll_token WHERE token = ?
                """, token);
        if (rows.isEmpty()) {
            return java.util.Optional.empty();
        }
        var r = rows.get(0);
        return java.util.Optional.of(new TokenRecord(
                ((Number) r.get("id")).longValue(),
                (String) r.get("token"),
                (String) r.get("target_agent_id"),
                ((Number) r.get("max_uses")).intValue(),
                ((Number) r.get("used_count")).intValue(),
                ((Number) r.get("status")).intValue(),
                database.readOffsetDateTime(r.get("expire_at")),
                r.get("created_by") instanceof Number n ? n.longValue() : null,
                (String) r.get("note"),
                r.get("group_id") instanceof Number n ? n.longValue() : null));
    }

    /** 生成新注册码（REST 端点 POST /api/hosts/enroll-token；启动种子与该端点共用） */
    public String create(Long createdBy, int maxUses, int validDays) {
        return create(createdBy, maxUses, validDays, null);
    }

    public String create(Long createdBy, int maxUses, int validDays, String name) {
        return create(createdBy, maxUses, validDays, name, null);
    }

    public String create(Long createdBy, int maxUses, int validDays, String name, Long groupId) {
        String note = name == null ? "" : name.strip();
        if (note.length() > 80 || note.codePoints().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("注册码名称最多 80 个字符，不能包含控制字符");
        }
        if (maxUses < 1 || maxUses > 10_000 || validDays < 1 || validDays > 365) {
            throw new IllegalArgumentException("注册码使用次数或有效期超出允许范围");
        }
        return insertCode(createdBy, maxUses, Duration.ofDays(validDays), note, groupId);
    }

    private String insertCode(Long createdBy, int maxUses, Duration lifetime, String note, Long groupId) {
        if (groupId != null && jdbc.queryForList("SELECT id FROM t_host_group WHERE id=?", groupId).isEmpty()) {
            throw new IllegalArgumentException("主机组不存在，请刷新后重新选择");
        }
        String token = "ENROLL-" + randomToken();
        jdbc.update("""
                INSERT INTO t_enroll_token (token, max_uses, expire_at, created_by, status, note, group_id)
                VALUES (?, ?, ?, ?, 1, ?, ?)
                """, token, maxUses, database.timestampAfter(lifetime), createdBy, note.isEmpty() ? null : note, groupId);
        return token;
    }

    /** 为存量主机生成绑定 agent_id 的一次性恢复注册码（1..168 小时）。 */
    public String createRecoveryToken(Long createdBy, String targetAgentId, int validHours, String note) {
        if (targetAgentId == null || targetAgentId.isBlank()) {
            throw new IllegalArgumentException("目标 Agent 不能为空");
        }
        if (validHours < 1 || validHours > 168) {
            throw new IllegalArgumentException("恢复注册码有效期必须在 1 到 168 小时之间");
        }
        String sanitizedNote = note == null ? null : note.trim();
        if (sanitizedNote != null && sanitizedNote.length() > 255) {
            sanitizedNote = sanitizedNote.substring(0, 255);
        }
        String token = "REENROLL-" + randomToken();
        jdbc.update("""
                INSERT INTO t_enroll_token (token, target_agent_id, max_uses, expire_at, created_by, status, note)
                VALUES (?, ?, 1, ?, ?, 1, ?)
                """, token, targetAgentId, database.timestampAfter(Duration.ofHours(validHours)), createdBy, sanitizedNote);
        return token;
    }

    /** 查询脱敏注册码列表（仅展示前缀与计数，绝不回传完整原始口令）。 */
    public List<Map<String, Object>> listTokens() {
        return listTokens(null, false, 200);
    }

    public List<Map<String, Object>> listTokens(Long before, boolean availableOnly, int limit) {
        // Keep historical and recovery records visible to administrators but never offer them for new installs.
        var rows = jdbc.queryForList("""
                SELECT t.id, CASE WHEN length(t.token)>=20 THEN substr(t.token, 1, 12) ELSE '' END || '...' AS "tokenPrefix",
                       t.target_agent_id, t.max_uses, t.used_count, t.status, t.expire_at, t.created_by,
                       t.group_id, g.name AS group_name, t.note, t.revoked_at, t.revoked_by, u.username AS creator, r.username AS revoker,
                       CASE WHEN t.status<>1 THEN 'revoked' WHEN t.expire_at<=CURRENT_TIMESTAMP THEN 'expired'
                            WHEN t.used_count>=t.max_uses THEN 'exhausted' ELSE 'active' END AS state
                FROM t_enroll_token t
                LEFT JOIN t_host_group g ON g.id=t.group_id
                LEFT JOIN t_user u ON u.id=t.created_by
                LEFT JOIN t_user r ON r.id=t.revoked_by
                WHERE t.id < ? AND (? = 0 OR (t.target_agent_id IS NULL AND t.status=1
                    AND t.expire_at>CURRENT_TIMESTAMP AND t.used_count<t.max_uses))
                ORDER BY t.id DESC LIMIT ?
                """, before == null ? Long.MAX_VALUE : before, availableOnly ? 1 : 0, limit);
        rows.forEach(row -> row.put("expireAt",
                database.readOffsetDateTime(row.get("expire_at")).toInstant().toEpochMilli()));
        return rows;
    }

    private Map<String, Object> availableCode(long id) {
        var rows = jdbc.queryForList("""
                SELECT token, expire_at, max_uses, used_count FROM t_enroll_token WHERE id=? AND target_agent_id IS NULL
                    AND status=1 AND used_count<max_uses AND expire_at>CURRENT_TIMESTAMP
                """, id);
        if (rows.isEmpty()) throw new IllegalArgumentException("安装注册码不可用，请刷新后重新选择");
        return rows.getFirst();
    }

    public String reveal(long id) {
        return (String) availableCode(id).get("token");
    }

    @Transactional
    public Map<String, Object> quickInstall(Long createdBy, Long groupId) {
        String token = insertCode(createdBy, 1, Duration.ofMinutes(10), "临时单机安装", groupId);
        return createInstallTicket(findByToken(token).orElseThrow().id());
    }

    @Transactional
    public Map<String, Object> createInstallTicket(long id) {
        var batch = availableCode(id);
        long now = System.currentTimeMillis();
        long deadline = database.readOffsetDateTime(batch.get("expire_at")).toInstant().toEpochMilli();
        int maxUses = ((Number) batch.get("max_uses")).intValue();
        int remaining = maxUses - ((Number) batch.get("used_count")).intValue();
        String ticket = TICKET_PREFIX + randomToken() + randomToken();
        jdbc.update("DELETE FROM t_enroll_install_ticket WHERE redeemed=FALSE AND expires_at_ms<=?", now);
        jdbc.update("INSERT INTO t_enroll_install_ticket(ticket_hash,token_id,expires_at_ms,reusable) VALUES (?,?,?,?)",
                EnrollService.sha256Hex(ticket), id, deadline, maxUses > 1);
        return Map.of("id", id, "ticket", ticket, "expireAt", deadline, "maxUses", maxUses, "remaining", remaining);
    }

    public List<Map<String, Object>> registeredHosts(long id, int page) {
        if (page < 1 || page > 500) throw new IllegalArgumentException("无效页码");
        var tokens = jdbc.queryForList("SELECT token FROM t_enroll_token WHERE id=?", String.class, id);
        if (tokens.isEmpty()) throw new IllegalArgumentException("注册码不存在");
        return jdbc.queryForList("""
                SELECT n.agent_id, a.hostname, a.ip, a.deleted, n.created_at_ms
                FROM t_enroll_nonce n LEFT JOIN t_agent a ON a.agent_id=n.agent_id
                WHERE n.token_hash=? OR n.token_hash IN (
                    SELECT ticket_hash FROM t_enroll_install_ticket WHERE token_id=? AND redeemed=TRUE)
                ORDER BY n.created_at_ms DESC,n.agent_id LIMIT 20 OFFSET ?
                """, EnrollService.sha256Hex(tokens.getFirst()), id, (page - 1) * 20);
    }

    /** 吊销注册码，阻止继续注册或重试。 */
    @Transactional
    public void revokeToken(long id, Long revokedBy) {
        int updated = jdbc.update("""
                UPDATE t_enroll_token
                SET status = 0, revoked_at = ?, revoked_by = ?
                WHERE id = ? AND status = 1
                """, System.currentTimeMillis(), revokedBy, id);
        if (updated != 1) {
            Integer exists = jdbc.queryForObject("SELECT count(*) FROM t_enroll_token WHERE id = ?", Integer.class, id);
            if (exists == null || exists == 0) {
                throw new IllegalArgumentException("注册码不存在");
            }
        }
    }

    public record TokenRecord(
            long id,
            String token,
            String targetAgentId,
            int maxUses,
            int usedCount,
            int status,
            OffsetDateTime expireAt,
            Long createdBy,
            String note,
            Long groupId) {}

    public boolean anyExists() {
        Integer count = jdbc.queryForObject(
                "SELECT COUNT(*) FROM t_enroll_token", Integer.class);
        return count != null && count > 0;
    }

    private static String randomToken() {
        String alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        SecureRandom rnd = new SecureRandom();
        StringBuilder sb = new StringBuilder(20);
        for (int i = 0; i < 20; i++) {
            sb.append(alphabet.charAt(rnd.nextInt(alphabet.length())));
        }
        return sb.toString();
    }
}
