package com.alinksec.service.upgrade;

import com.alinksec.service.command.CommandService;
import com.alinksec.service.config.AlinkSecProperties;
import com.alinksec.service.download.AgentDownloadTokenService;
import com.alinksec.proto.CmdAgentUpgrade;
import com.alinksec.proto.Command;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.io.IOException;
import java.io.InputStream;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Agent 灰度升级（docs/01 §6.4）：
 * 上传升级包（sha256 服务端核算）→ 选定主机下发 CmdAgentUpgrade
 * → Agent 限速下载校验替换 → 退出由 systemd/SCM 拉起新版本 → 心跳上报新版本。
 * 独立看护确认新进程健康，失败自动恢复旧版本；仅支持声明升级契约 1 的原生服务。
 */
@Service
public class UpgradeService {

    private static final Logger log = LoggerFactory.getLogger(UpgradeService.class);
    private static final Set<String> PLATFORMS = Set.of("linux-amd64", "linux-arm64", "windows-amd64");

    private final JdbcTemplate jdbc;
    private final CommandService commandService;
    private final AlinkSecProperties props;
    private final AgentDownloadTokenService downloadTokens;

    public UpgradeService(JdbcTemplate jdbc, CommandService commandService, AlinkSecProperties props,
                          AgentDownloadTokenService downloadTokens) {
        this.jdbc = jdbc;
        this.commandService = commandService;
        this.props = props;
        this.downloadTokens = downloadTokens;
    }

    /** 上传升级包：{version, platform} 由前端指定，落盘 + 记录。 */
    public Map<String, Object> upload(InputStream in, String version, String platform,
                                      String notes, Long uploadedBy) throws IOException {
        if (version == null || version.isBlank() || platform == null || platform.isBlank()) {
            throw new IllegalArgumentException("version 与 platform 必填（如 1.2.0 / linux-amd64）");
        }
        requirePlatform(platform);
        if (!version.matches("[A-Za-z0-9][A-Za-z0-9._+\\-]{0,31}")) {
            throw new IllegalArgumentException("version 必须是最多32字符的安全版本标识");
        }
        Path dir = Path.of(props.getUpgrade().getStorageDir());
        Files.createDirectories(dir);
        Path tmp = Files.createTempFile(dir,"upload-",".pkg");
        Path destination=dir.resolve(version+"-"+platform+".bin");
        boolean moved=false, saved=false;
        try {
            try(var output=Files.newOutputStream(tmp)) {
                byte[] buffer=new byte[8192];long total=0;int count;
                while((count=in.read(buffer))!=-1) {
                    total+=count;if(total>128L*1024*1024) throw new IllegalArgumentException("Agent升级包不能超过128MiB");
                    output.write(buffer,0,count);
                }
            }
            Integer exists = jdbc.queryForObject(
                    "SELECT count(*) FROM t_agent_upgrade_package WHERE version = ? AND platform = ?",
                    Integer.class, version, platform);
            if (exists != null && exists > 0) {
                throw new IllegalArgumentException("该版本已存在: " + version + "/" + platform);
            }
            checkExecutable(tmp, platform);
            String sha256 = sha256(tmp);
            String packageKey = version + "-" + platform + ".bin";
            // CREATE_NEW performs the existence check and creation atomically;
            // a plain move can race another publisher's destination check.
            try(var output=Files.newOutputStream(destination,java.nio.file.StandardOpenOption.CREATE_NEW,
                    java.nio.file.StandardOpenOption.WRITE)) {
                moved=true;
                Files.copy(tmp,output);
            }
            jdbc.update("""
                    INSERT INTO t_agent_upgrade_package (version, platform, package_key, sha256, size, notes, uploaded_by)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """, version, platform, packageKey, sha256, Files.size(dir.resolve(packageKey)),
                    notes, uploadedBy);
            if (TransactionSynchronizationManager.isSynchronizationActive()) {
                TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                    @Override
                    public void afterCompletion(int status) {
                        if (status != STATUS_COMMITTED) {
                            try {
                                Files.deleteIfExists(destination);
                            } catch (IOException ignored) {
                            }
                        }
                    }
                });
            }
            saved=true;
            log.info("升级包已上传: version={} platform={} sha256={}", version, platform, sha256);
            return Map.of("version", version, "platform", platform, "sha256", sha256);
        } finally {
            try { Files.deleteIfExists(tmp); }
            finally { if(moved && !saved) Files.deleteIfExists(destination); }
        }
    }

    /** 灰度下发：按 agent 列表（前端选分组/多选），逐台下发指令。 */
    public Map<String, Object> dispatch(long packageId, List<String> agentIds, Long operatedBy) {
        Map<String, Object> pkg = jdbc.queryForMap(
                "SELECT version, platform, package_key, sha256 FROM t_agent_upgrade_package WHERE id = ?",
                packageId);
        String platform = (String) pkg.get("platform");
        requirePlatform(platform);
        agentIds = agentIds == null ? List.of() : agentIds.stream()
                .filter(a -> a != null && !a.isBlank()).distinct().toList();
        if (agentIds.isEmpty()) {
            throw new IllegalArgumentException("请选择升级目标主机");
        }
        int maxTargets = props.getCommandDispatch().getMaxTargetsPerUpgrade();
        if (agentIds.size() > maxTargets) {
            throw new IllegalArgumentException("单次升级最多选择 " + maxTargets + " 台主机");
        }
        // Validate every target before creating any command in a mixed-architecture batch.
        int onlineCount = 0;
        for (String agentId : agentIds) {
            List<Map<String, Object>> hosts = jdbc.queryForList(
                    """
                    SELECT a.os_type, a.arch, a.upgrade_contract, a.status,
                           EXISTS(SELECT 1 FROM t_command c WHERE c.agent_id=a.agent_id
                             AND c.type='agent_upgrade' AND c.status BETWEEN 0 AND 3) AS upgrade_pending
                    FROM t_agent a WHERE a.agent_id=? AND a.status<>4 AND a.deleted=false
                    """, agentId);
            if (hosts.isEmpty()) {
                throw new IllegalArgumentException("升级目标主机不存在: " + agentId);
            }
            Map<String, Object> host = hosts.get(0);
            if (com.alinksec.service.config.DatabaseDialect.readBoolean(host.get("upgrade_pending"))) {
                throw new IllegalArgumentException("主机已有未结束的升级指令，请先核对升级批次: " + agentId);
            }
            if (!(host.get("upgrade_contract") instanceof Number capability) || capability.intValue()!=1) {
                throw new IllegalArgumentException("主机未声明原生升级看护能力，请先人工更新 Agent 并作为 systemd/SCM 服务启动: " + agentId);
            }
            String target = hostPlatform(((Number) host.get("os_type")).intValue(), (String) host.get("arch"));
            if (!platform.equals(target)) {
                throw new IllegalArgumentException("升级包平台 " + platform + " 与主机 " + agentId
                        + " 的平台 " + target + " 不匹配");
            }
            if (host.get("status") instanceof Number st && st.intValue() == 1) {
                onlineCount++;
            }
        }
        int offlineCount = agentIds.size() - onlineCount;
        try (var batch = commandService.openBatch(agentIds.size(), true)) {
            for (String agentId : agentIds) {
                CmdAgentUpgrade cmd = CmdAgentUpgrade.newBuilder()
                        .setVersion((String) pkg.get("version"))
                        .setDownloadUrl(downloadUrl(agentId, (String) pkg.get("package_key")))
                        .setSha256((String) pkg.get("sha256"))
                        .setExecutionContract(1)
                        .build();
                commandService.dispatch(agentId, Command.newBuilder().setAgentUpgrade(cmd), operatedBy);
            }
            log.info("升级指令已下发: version={} agents={} online={} offline={}", pkg.get("version"), agentIds.size(), onlineCount, offlineCount);
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("dispatched", agentIds.size());
            result.put("queued", agentIds.size());
            result.put("onlineCount", onlineCount);
            result.put("offlineCount", offlineCount);
            result.put("version", pkg.get("version"));
            if (batch != null) {
                result.put("batchId", batch.batchId());
                result.put("batchCount", batch.batchCount());
                result.put("batchSize", batch.batchSize());
                result.put("batchIntervalMs", batch.batchIntervalMs());
            }
            return result;
        }
    }

    // Reject archives and platform mistakes before publication. The Agent still
    // verifies the digest, Go build information and the running version itself.
    static void checkExecutable(Path path, String platform) throws IOException {
        try (var file = new java.io.RandomAccessFile(path.toFile(), "r")) {
            if (file.length() >= 64) {
                if (platform.startsWith("linux-")) {
                    if (file.readInt() == 0x7f454c46 && file.readUnsignedByte() == 2 && file.readUnsignedByte() == 1) {
                        file.seek(18);
                        int machine = Short.toUnsignedInt(Short.reverseBytes(file.readShort()));
                        if (machine == (platform.equals("linux-arm64") ? 183 : 62)) return;
                    }
                } else if (file.readUnsignedShort() == 0x4d5a) {
                    file.seek(60);
                    long position = Integer.toUnsignedLong(Integer.reverseBytes(file.readInt()));
                    if (position >= 64 && position <= file.length() - 26) {
                        file.seek(position);
                        if (file.readInt() == 0x50450000 && file.readUnsignedShort() == 0x6486) {
                            file.seek(position + 24);
                            if (file.readUnsignedShort() == 0x0b02) return;
                        }
                    }
                }
            }
        }
        throw new IllegalArgumentException("文件与所选平台不符，请上传对应的 Agent 可执行文件，勿上传压缩包");
    }

    private static void requirePlatform(String platform) {
        if (platform == null || !PLATFORMS.contains(platform)) {
            throw new IllegalArgumentException("不支持的 Agent 平台: " + platform);
        }
    }

    private static String hostPlatform(int osType, String arch) {
        String os = switch (osType) {
            case 1 -> "linux";
            case 2 -> "windows";
            default -> "unknown";
        };
        // Older Agents reported kernel names from gopsutil instead of Go architecture names.
        String normalized = switch (arch == null ? "" : arch.toLowerCase(Locale.ROOT)) {
            case "amd64", "x86_64", "x64" -> "amd64";
            case "arm64", "aarch64" -> "arm64";
            default -> "unknown";
        };
        return os + "-" + normalized;
    }

    public List<Map<String, Object>> packages() {
        return jdbc.queryForList(
                "SELECT id, version, platform, sha256, size, notes, created_at "
                        + "FROM t_agent_upgrade_package ORDER BY created_at DESC");
    }

    /** 当前各版本 Agent 分布（心跳刷新的 agent_version） */
    public List<Map<String, Object>> versionDistribution() {
        return jdbc.queryForList("""
                SELECT agent_version AS version, count(*) AS count,
                        SUM(CASE WHEN status=1 THEN 1 ELSE 0 END) AS online_count,
                        SUM(CASE WHEN upgrade_contract=1 THEN 1 ELSE 0 END) AS capable_count,
                        CASE WHEN SUM(CASE WHEN status <> 1 THEN 1 ELSE 0 END) = 0 THEN true ELSE false END AS all_online
                FROM t_agent WHERE deleted = false AND status<>4
                GROUP BY agent_version ORDER BY count DESC
                """);
    }

    /** 最近升级批次汇总（按 batch_id 分组，兼容未设置 batch_id 的单机指令） */
    public List<Map<String, Object>> batches(int limit) {
        int safeLimit = Math.max(1, Math.min(limit, 50));
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT COALESCE(NULLIF(c.batch_id, ''), c.cmd_id) AS batch_id,
                       MIN(c.created_at) AS created_at,
                       MAX(c.id) AS last_id,
                       COUNT(*) AS total,
                       SUM(CASE WHEN c.status = 0 THEN 1 ELSE 0 END) AS pending_count,
                       SUM(CASE WHEN c.status = 1 THEN 1 ELSE 0 END) AS sent_count,
                       SUM(CASE WHEN c.status = 2 THEN 1 ELSE 0 END) AS received_count,
                       SUM(CASE WHEN c.status = 3 THEN 1 ELSE 0 END) AS running_count,
                       SUM(CASE WHEN c.status = 4 THEN 1 ELSE 0 END) AS done_count,
                       SUM(CASE WHEN c.status = 5 THEN 1 ELSE 0 END) AS failed_count,
                       SUM(CASE WHEN c.status = 6 THEN 1 ELSE 0 END) AS timeout_count,
                       MIN(CAST(c.payload AS TEXT)) AS sample_payload
                FROM t_command c
                WHERE c.type = 'agent_upgrade'
                GROUP BY COALESCE(NULLIF(c.batch_id, ''), c.cmd_id)
                ORDER BY last_id DESC
                LIMIT ?
                """, safeLimit);
        for (Map<String, Object> row : rows) {
            row.put("target_version", extractUpgradeVersion(row.remove("sample_payload")));
        }
        return rows;
    }

    /** 单个升级批次的逐主机执行状态与回执（区分离线待派发、成功、已回退、需人工检查与超时待确认） */
    public List<Map<String, Object>> batchDetail(String batchId) {
        if (batchId == null || batchId.isBlank() || batchId.length() > 128) {
            throw new IllegalArgumentException("升级批次编号无效");
        }
        String key = batchId.trim();
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT c.cmd_id, COALESCE(NULLIF(c.batch_id, ''), c.cmd_id) AS batch_id,
                       c.agent_id, a.hostname, a.status AS agent_status, a.agent_version AS reported_version,
                       c.status AS command_status, c.retry_count, c.created_at, c.sent_at, c.finished_at,
                       CAST(c.payload AS TEXT) AS payload_json, CAST(c.result AS TEXT) AS result_json
                FROM t_command c
                LEFT JOIN t_agent a ON a.agent_id = c.agent_id
                WHERE c.type = 'agent_upgrade' AND (c.batch_id = ? OR ((c.batch_id IS NULL OR c.batch_id = '') AND c.cmd_id = ?))
                ORDER BY c.batch_index ASC, c.id ASC
                """, key, key);
        for (Map<String, Object> row : rows) {
            row.put("target_version", extractUpgradeVersion(row.remove("payload_json")));
            Object rawResultObj = row.remove("result_json");
            String rawResult = rawResultObj == null ? "" : String.valueOf(rawResultObj);
            String message = "";
            Map<String, Object> lateAck = null;
            if (!rawResult.isBlank()) {
                try {
                    var node = com.alinksec.common.util.JsonUtils.read(rawResult);
                    message = node.path("message").asText(node.path("reason").asText(""));
                    if (node.has("late_ack") && node.get("late_ack").isObject()) {
                        @SuppressWarnings("unchecked")
                        Map<String, Object> parsedLate = com.alinksec.common.util.JsonUtils.read(node.get("late_ack").toString(), Map.class);
                        lateAck = parsedLate;
                    }
                } catch (RuntimeException ignored) {
                    message = rawResult;
                }
            }
            row.put("result_message", message);
            if (lateAck != null) {
                row.put("late_ack", lateAck);
            }
            int cmdStatus = row.get("command_status") instanceof Number n ? n.intValue() : -1;
            int agentStatus = row.get("agent_status") instanceof Number n ? n.intValue() : 0;
            row.put("upgrade_outcome", classifyUpgradeOutcome(cmdStatus, agentStatus, message));
        }
        return rows;
    }

    private static String extractUpgradeVersion(Object rawPayload) {
        if (rawPayload == null) {
            return "";
        }
        try {
            var node = com.alinksec.common.util.JsonUtils.read(String.valueOf(rawPayload));
            String encoded = node.path("command_b64").asText("");
            if (!encoded.isBlank()) {
                Command cmd = Command.parseFrom(java.util.Base64.getDecoder().decode(encoded));
                if (cmd.hasAgentUpgrade()) {
                    return cmd.getAgentUpgrade().getVersion();
                }
            }
            var up = node.has("agentUpgrade") ? node.path("agentUpgrade") : node.path("agent_upgrade");
            return up.path("version").asText("");
        } catch (Exception ignored) {
            return "";
        }
    }

    private static String classifyUpgradeOutcome(int cmdStatus, int agentStatus, String message) {
        String lower = message == null ? "" : message.toLowerCase(Locale.ROOT);
        return switch (cmdStatus) {
            case 0 -> agentStatus == 1 ? "pending_queued" : "pending_offline";
            case 1 -> "sent";
            case 2 -> "received";
            case 3 -> "running";
            case 4 -> "succeeded";
            case 5 -> (lower.contains("回滚") || lower.contains("回退") || lower.contains("rollback") || lower.contains("rolled back") || lower.contains("restored"))
                    ? "rolled_back" : "failed_manual_check";
            case 6 -> "timeout_unconfirmed";
            default -> "unknown";
        };
    }

    public Path packagePath(String packageKey) {
        String name = Path.of(packageKey).getFileName().toString();
        return Path.of(props.getUpgrade().getStorageDir()).resolve(name);
    }

    private String downloadUrl(String agentId, String packageKey) {
        String base = props.getUpgrade().getDownloadBaseUrl().replaceAll("/+$", "");
        return base + "/api/upgrade/download?packageKey=" + URLEncoder.encode(packageKey, StandardCharsets.UTF_8)
                + "&token=" + downloadTokens.issue(agentId, "agent-upgrade", packageKey);
    }

    private static String sha256(Path file) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) {
                md.update(buf, 0, n);
            }
            return HexFormat.of().formatHex(md.digest());
        } catch (Exception e) {
            throw new IOException("sha256 计算失败", e);
        }
    }
}
