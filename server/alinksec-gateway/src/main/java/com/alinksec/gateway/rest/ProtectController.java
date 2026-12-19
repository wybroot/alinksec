package com.alinksec.gateway.rest;

import com.alinksec.common.web.ApiResult;
import com.alinksec.gateway.AuditContext;
import com.alinksec.service.audit.AuditService;
import com.alinksec.service.protect.ProtectRuleService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * 实时防护：引擎清单 / 主机防护状态 / 防护规则（诱饵/加密行为）/ 安全处置下发。
 * 诱饵参数由 Agent 本地 agent.yml 执行（本地秒级响应），平台侧为规则源与展示。
 */
@RestController
@RequestMapping("/api/protect")
public class ProtectController {

    private final JdbcTemplate jdbc;
    private final ProtectRuleService protectRuleService;
    private final com.alinksec.service.protect.WindowsLoginService windowsLogin;
    private final com.alinksec.service.protect.FileWatchService fileWatch;
    private final com.alinksec.service.protect.EngineStatusService engineStatus;
    private final com.alinksec.service.protect.ProtectionStatusService protectionStatus;
    private volatile AuditService auditService;

    public ProtectController(JdbcTemplate jdbc, ProtectRuleService protectRuleService, com.alinksec.service.protect.WindowsLoginService windowsLogin,
                             com.alinksec.service.protect.FileWatchService fileWatch,
                             com.alinksec.service.protect.EngineStatusService engineStatus,
                             com.alinksec.service.protect.ProtectionStatusService protectionStatus) {
        this.jdbc = jdbc;
        this.protectRuleService = protectRuleService;
        this.windowsLogin = windowsLogin;
        this.fileWatch = fileWatch;
        this.engineStatus = engineStatus;
        this.protectionStatus = protectionStatus;
    }

    @Autowired(required = false)
    public void setAuditService(AuditService auditService) {
        this.auditService = auditService;
    }

    /** 引擎清单与各自近期运行观测；缺少独立证据的引擎保持未确认 */
    @GetMapping("/engines")
    public ApiResult<List<Map<String, Object>>> engines() {
        return ApiResult.ok(engineStatus.engines());
    }

    /** 逐主机、逐引擎、逐规则实际应用与有效防护覆盖 */
    @GetMapping("/coverage")
    public ApiResult<Map<String, Object>> coverage(
            @RequestParam(defaultValue = "1") int page,
            @RequestParam(defaultValue = "20") int pageSize,
            @RequestParam(required = false) String keyword,
            @RequestParam(defaultValue = "all") String state) {
        return ApiResult.ok(protectionStatus.coverage(page, pageSize, keyword, state));
    }

    /** 各主机防护开关状态 */
    @GetMapping("/status")
    public ApiResult<List<Map<String, Object>>> status() {
        return ApiResult.ok(jdbc.queryForList("""
                SELECT agent_id, hostname, ip, status, protect_enabled, last_heartbeat
                FROM t_agent WHERE status <> 4
                ORDER BY protect_enabled DESC, hostname
                """));
    }

    @GetMapping("/windows-login-status")
    public ApiResult<Map<String,Object>> windowsLoginStatus(@RequestParam(defaultValue="1") int page,@RequestParam(defaultValue="20") int pageSize) {
        return ApiResult.ok(windowsLogin.status(page,pageSize));
    }

    @GetMapping("/file-watch-status")
    public ApiResult<Map<String,Object>> fileWatchStatus(@RequestParam(defaultValue="1") int page,@RequestParam(defaultValue="20") int pageSize) {
        return ApiResult.ok(fileWatch.status(page,pageSize));
    }

    /** 防护规则清单（docs/03 t_protect_rule：诱饵 PR-0010 / 加密行为 PR-0011 内置） */
    @GetMapping("/rules")
    public ApiResult<List<Map<String, Object>>> rules() {
        return ApiResult.ok(protectRuleService.listRules());
    }

    /** 编辑规则（match/actions/enabled；内置规则可调不可删），version 递增并绑定策略同步批次审计（BKL-035） */
    @PutMapping("/rules/{ruleId}")
    public ApiResult<Map<String, Object>> updateRule(@PathVariable String ruleId, @RequestBody Map<String, Object> body,
                                                     HttpServletRequest request) {
        Long uid = AuditContext.actorUid(request);
        var result = AuditContext.runCritical(auditService, request, "protect_rule_update", "rule", ruleId, null,
                () -> protectRuleService.updateRuleWithTrace(ruleId, body, uid),
                null,
                r -> r != null ? r.batchId() : null,
                r -> r == null ? null : ("policy_version=" + r.policyVersion() + ",dispatched=" + r.dispatchedCount()));
        Map<String, Object> out = new java.util.LinkedHashMap<>();
        out.put("policyVersion", result.policyVersion());
        out.put("batchId", result.batchId());
        out.put("dispatchedCount", result.dispatchedCount());
        out.put("commandIds", result.commandIds());
        return ApiResult.ok(out);
    }

    /** 双向追溯规则变更审计与策略同步批次/单条同步指令（BKL-035） */
    @GetMapping("/policy-syncs")
    public ApiResult<Map<String, Object>> tracePolicySync(@RequestParam(required = false) String batchId,
                                                          @RequestParam(required = false) String cmdId) {
        return ApiResult.ok(protectRuleService.tracePolicySync(batchId, cmdId));
    }

    /** 勒索拦截记录（decoy_tamper / ransom_behavior 事件流） */
    @GetMapping("/blocks")
    public ApiResult<List<Map<String, Object>>> blocks(@RequestParam(defaultValue = "50") int limit) {
        return ApiResult.ok(protectRuleService.listBlocks(Math.min(limit, 200)));
    }

    /** 查询安全处置命令及逐条回执终态（含操作人、进程实例与迟到 ACK） */
    @GetMapping("/actions")
    public ApiResult<List<Map<String, Object>>> listActions(@RequestParam(required = false) String agentId,
                                                            @RequestParam(defaultValue = "20") int limit) {
        return ApiResult.ok(protectRuleService.listActions(agentId, limit));
    }

    /**
     * 安全处置下发：action = kill(target=PID/进程路径) / isolate / restore / block_ip / unblock_ip。
     * Agent 端 executeProtectAction 执行并回 ACK（docs/05 §2.3 处置链）。
     */
    @PostMapping("/actions")
    public ApiResult<Map<String, Object>> actions(@RequestBody Map<String, Object> body,
                                                  HttpServletRequest request) {
        String agentId = asStringField(body.get("agentId"), "agentId");
        String action = asStringField(body.get("action"), "action");
        if (agentId == null || agentId.isBlank() || action == null || action.isBlank()) {
            throw new IllegalArgumentException("agentId 与 action 必填");
        }
        String target = asTargetField(body.get("target"));
        String reason = asStringField(body.get("reason"), "reason");
        if (reason == null) {
            reason = "";
        }
        Long processCreateTimeMs = asOptionalLong(body.get("processCreateTimeMs"), "processCreateTimeMs");
        String processExe = asStringField(body.get("processExe"), "processExe");
        Integer deadlineSec = asOptionalInt(body.get("deadlineSec"), "deadlineSec");
        Long durationSec = asOptionalLong(body.get("durationSec"), "durationSec");
        Long uid = AuditContext.actorUid(request);
        String summary = switch (action) {
            case "kill" -> "action=kill target=" + target + (processCreateTimeMs != null ? " createTimeMs=" + processCreateTimeMs : "");
            case "block_ip" -> "action=block_ip target=" + target + " durationSec=" + (durationSec != null ? durationSec : ProtectRuleService.DEFAULT_IP_BLOCK_DURATION_SECONDS);
            case "unblock_ip" -> "action=unblock_ip target=" + target;
            default -> "action=" + action;
        };
        String finalReason = reason;
        String cmdId = AuditContext.runCritical(auditService, request, "protect_action", "agent", agentId, summary,
                () -> protectRuleService.dispatchAction(agentId, action, target, finalReason, uid,
                        processCreateTimeMs, processExe, deadlineSec, durationSec),
                null, id -> id, null);
        return ApiResult.ok(Map.of("dispatched", true, "cmdId", cmdId));
    }

    private static Long asOptionalLong(Object raw, String name) {
        if (raw == null) {
            return null;
        }
        if (raw instanceof Integer || raw instanceof Long) {
            return ((Number) raw).longValue();
        }
        if (raw instanceof String s && !s.isBlank()) {
            try {
                return Long.parseLong(s.trim());
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException(name + " 必须为整数");
            }
        }
        throw new IllegalArgumentException(name + " 必须为整数");
    }

    private static Integer asOptionalInt(Object raw, String name) {
        if (raw == null) {
            return null;
        }
        if (raw instanceof Integer i) {
            return i;
        }
        if (raw instanceof Long l && l >= Integer.MIN_VALUE && l <= Integer.MAX_VALUE) {
            return l.intValue();
        }
        if (raw instanceof String s && !s.isBlank()) {
            try {
                return Integer.parseInt(s.trim());
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException(name + " 必须为整数");
            }
        }
        throw new IllegalArgumentException(name + " 必须为整数");
    }

    private static String asStringField(Object raw, String name) {
        if (raw == null) {
            return null;
        }
        if (raw instanceof String s) {
            return s;
        }
        throw new IllegalArgumentException(name + " 必须为字符串");
    }

    private static String asTargetField(Object raw) {
        if (raw == null) {
            return "";
        }
        if (raw instanceof String s) {
            return s;
        }
        if (raw instanceof Number n) {
            return n.toString();
        }
        throw new IllegalArgumentException("target 必须为字符串或数字");
    }
}
