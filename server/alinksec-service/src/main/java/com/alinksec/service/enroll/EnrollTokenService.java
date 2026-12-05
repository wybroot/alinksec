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
 * 一次性注册码（t_enroll_token）：校验 + 原子核销。
 * 核销使用条件 UPDATE（status=1 且未过期且 used_count<max_uses），失败后回查定位原因。
 */
@Service
public class EnrollTokenService {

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
                SELECT id, token, target_agent_id, max_uses, used_count, status, expire_at, created_by, note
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
                (String) r.get("note")));
    }

    /** 生成新注册码（REST 端点 POST /api/hosts/enroll-token；启动种子与该端点共用） */
    public String create(Long createdBy, int maxUses, int validDays) {
        if (maxUses < 1 || maxUses > 10_000 || validDays < 1 || validDays > 365) {
            throw new IllegalArgumentException("注册码使用次数或有效期超出允许范围");
        }
        String token = "ENROLL-" + randomToken();
        jdbc.update("""
                INSERT INTO t_enroll_token (token, max_uses, expire_at, created_by, status)
                VALUES (?, ?, ?, ?, 1)
                """, token, maxUses, database.timestampAfter(Duration.ofDays(validDays)), createdBy);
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
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT id, token, target_agent_id, max_uses, used_count, status, expire_at, created_by, note, revoked_at, revoked_by
                FROM t_enroll_token
                ORDER BY id DESC
                LIMIT 200
                """);
        for (Map<String, Object> row : rows) {
            Object raw = row.remove("token");
            String tokenStr = raw == null ? "" : raw.toString();
            String prefix = tokenStr.length() > 12 ? tokenStr.substring(0, 12) + "..." : tokenStr;
            row.put("tokenPrefix", prefix);
        }
        return rows;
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
            String note) {}

    public boolean anyExists() {
        Integer count = jdbc.queryForObject(
                "SELECT COUNT(*) FROM t_enroll_token WHERE status = 1 AND expire_at > CURRENT_TIMESTAMP", Integer.class);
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
