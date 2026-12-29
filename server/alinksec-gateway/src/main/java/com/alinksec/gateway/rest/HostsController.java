package com.alinksec.gateway.rest;

import com.alinksec.common.web.ApiResult;
import com.alinksec.gateway.AuditContext;
import com.alinksec.gateway.channel.ConnectionRegistry;
import com.alinksec.proto.CmdAgentControl;
import com.alinksec.proto.CmdCollectNow;
import com.alinksec.proto.Command;
import com.alinksec.service.agent.AgentIdentityService;
import com.alinksec.service.audit.AuditService;
import com.alinksec.service.command.CommandService;
import com.alinksec.service.enroll.EnrollTokenService;
import com.alinksec.service.protect.ProtectRuleService;
import com.alinksec.service.query.HostQueryService;
import com.fasterxml.jackson.databind.JsonNode;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import jakarta.servlet.http.HttpServletRequest;

import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/**
 * 主机与资产管理。
 */
@RestController
@RequestMapping("/api/hosts")
public class HostsController {

    private static final SecureRandom RNG = new SecureRandom();

    private final HostQueryService query;
    private final CommandService commandService;
    private final ProtectRuleService protectRuleService;
    private final EnrollTokenService enrollTokenService;
    private volatile AuditService auditService;
    private volatile AgentIdentityService identityService;
    private volatile ConnectionRegistry connectionRegistry;

    public HostsController(HostQueryService query, CommandService commandService,
                           ProtectRuleService protectRuleService, EnrollTokenService enrollTokenService) {
        this.query = query;
        this.commandService = commandService;
        this.protectRuleService = protectRuleService;
        this.enrollTokenService = enrollTokenService;
    }

    @Autowired(required = false)
    public void setAuditService(AuditService auditService) {
        this.auditService = auditService;
    }

    @Autowired(required = false)
    public void setIdentityService(AgentIdentityService identityService) {
        this.identityService = identityService;
    }

    @Autowired(required = false)
    public void setConnectionRegistry(ConnectionRegistry connectionRegistry) {
        this.connectionRegistry = connectionRegistry;
    }

    @org.springframework.beans.factory.annotation.Autowired
    private org.springframework.jdbc.core.JdbcTemplate maintenanceSql;
    @org.springframework.transaction.annotation.Transactional
    @PostMapping("/{agentId}/maintenance")
    public ApiResult<?> maintenance(@PathVariable String agentId,@org.springframework.web.bind.annotation.RequestBody java.util.Map<String,Long> body) {
        long seconds=body.getOrDefault("seconds",0L);
        if(seconds<0 || seconds>86400)throw new IllegalArgumentException("维护时长必须在0到86400秒之间");
        if(maintenanceSql.update("UPDATE t_agent SET maintenance_until=?,offline_alerted=CASE WHEN ?>0 THEN FALSE ELSE offline_alerted END WHERE agent_id=? AND deleted=FALSE AND status IN (0,1,2)",seconds==0?0:System.currentTimeMillis()/1000+seconds,seconds,agentId)!=1)throw new IllegalArgumentException("主机不存在或已禁用");
        if(seconds>0)maintenanceSql.update("UPDATE t_alert SET status=2,handle_remark='计划维护窗口内抑制离线通知',handled_at=CURRENT_TIMESTAMP WHERE agent_id=? AND event_type='host_offline' AND status IN(0,1)",agentId);
        return ApiResult.ok();
    }

    @GetMapping
    public ApiResult<Map<String, Object>> list(@RequestParam(required = false) String keyword,
                                               @RequestParam(required = false) Integer status,
                                               @RequestParam(required = false) Integer isolationStatus,
                                               @RequestParam(required = false) Long groupId,
                                               @RequestParam(defaultValue = "1") int page,
                                               @RequestParam(defaultValue = "20") int size) {
        return ApiResult.ok(query.list(keyword, status, isolationStatus, groupId,
                Math.max(page, 1), Math.max(1, Math.min(size, 100))));
    }

    @GetMapping("/groups")
    public ApiResult<List<Map<String, Object>>> groups() {
        return ApiResult.ok(query.groups());
    }

    @PostMapping("/groups")
    public ApiResult<Map<String, Object>> createGroup(@RequestBody(required = false) Map<String, Object> body,
                                                      HttpServletRequest request) {
        String name = body != null && body.get("name") != null ? String.valueOf(body.get("name")) : "";
        String description = body != null && body.get("description") != null ? String.valueOf(body.get("description")) : "";
        AuditContext.setAction(request, "host_group_create", "host_group", name.trim(), false);
        return ApiResult.ok(query.createGroup(name, description));
    }

    @DeleteMapping("/groups/{groupId}")
    public ApiResult<Map<String, Object>> deleteGroup(@PathVariable long groupId, HttpServletRequest request) {
        AuditContext.setAction(request, "host_group_delete", "host_group", String.valueOf(groupId), false);
        return ApiResult.ok(query.deleteGroup(groupId));
    }

    private static Long groupValue(JsonNode node) {
        if (node != null && node.isNull()) return null;
        if (node == null || !node.isIntegralNumber() || !node.canConvertToLong() || node.longValue() <= 0) {
            throw new IllegalArgumentException("请指定有效的主机组 ID，未分组请传 null");
        }
        return node.longValue();
    }

    @PutMapping("/groups/members")
    public ApiResult<Integer> moveMembers(@RequestBody JsonNode body, HttpServletRequest request) {
        Long target = groupValue(body.get("groupId"));
        JsonNode rows = body.path("members");
        if (!rows.isArray() || rows.isEmpty() || rows.size() > 100) {
            throw new IllegalArgumentException("每次请选择 1 至 100 台主机");
        }
        var members = new java.util.ArrayList<HostQueryService.Member>();
        for (JsonNode row : rows) {
            String id = row.path("agentId").textValue();
            if (id == null || id.isBlank()) throw new IllegalArgumentException("主机 ID 无效");
            members.add(new HostQueryService.Member(id, groupValue(row.get("groupId"))));
        }
        AuditContext.setAction(request, "host_group_move", "host_group", target == null ? "none" : target.toString(), false);
        AuditContext.setDetailSummary(request, "count=" + members.size() + ",groupId=" + target);
        return ApiResult.ok(query.moveMembers(target, members));
    }

    @PutMapping("/{agentId}/group")
    public ApiResult<Map<String, Object>> assignGroup(@PathVariable String agentId,
                                                      @RequestBody(required = false) Map<String, Object> body,
                                                      HttpServletRequest request) {
        Long groupId = null;
        if (body != null && body.get("groupId") != null && !String.valueOf(body.get("groupId")).isBlank()) {
            Object raw = body.get("groupId");
            if (raw instanceof Number n) {
                groupId = n.longValue();
            } else {
                try {
                    groupId = Long.parseLong(String.valueOf(raw).trim());
                } catch (NumberFormatException ex) {
                    throw new IllegalArgumentException("主机组 ID 无效");
                }
            }
        }
        AuditContext.setAction(request, "host_group_assign", "agent", agentId, false);
        AuditContext.setDetailSummary(request, "groupId=" + (groupId == null ? "none" : groupId));
        return ApiResult.ok(query.assignHostGroup(agentId, groupId));
    }

    @GetMapping("/{agentId}")
    public ApiResult<Map<String, Object>> detail(@PathVariable String agentId) {
        Map<String, Object> detail = query.detail(agentId);
        if (detail == null) {
            return ApiResult.error(20007, "Agent 不存在");
        }
        return ApiResult.ok(detail);
    }

    @GetMapping("/{agentId}/software")
    public ResponseEntity<ApiResult<List<Map<String, Object>>>> software(@PathVariable String agentId,
                                                                          @RequestParam(required = false) String keyword,
                                                                          @RequestParam(defaultValue = "1") int page,
                                                                          @RequestParam(defaultValue = "50") int size) {
        int safePage = Math.max(1, page);
        int safeSize = Math.max(1, Math.min(size, 500));
        long total = query.softwareCount(agentId, keyword);
        List<Map<String, Object>> rows = query.software(agentId, keyword, safePage, safeSize);
        return ResponseEntity.ok()
                .header("X-Total-Count", String.valueOf(total))
                .body(ApiResult.ok(rows));
    }

    @GetMapping("/{agentId}/ports")
    public ApiResult<List<Map<String, Object>>> ports(@PathVariable String agentId) {
        return ApiResult.ok(query.ports(agentId));
    }

    @GetMapping("/{agentId}/processes")
    public ApiResult<List<Map<String, Object>>> processes(@PathVariable String agentId) {
        return ApiResult.ok(query.processes(agentId));
    }

    @GetMapping("/{agentId}/accounts")
    public ApiResult<List<Map<String, Object>>> accounts(@PathVariable String agentId) {
        return ApiResult.ok(query.accounts(agentId));
    }

    @GetMapping("/{agentId}/disks")
    public ApiResult<List<Map<String, Object>>> disks(@PathVariable String agentId) {
        return ApiResult.ok(query.disks(agentId));
    }

    @GetMapping("/{agentId}/containers")
    public ApiResult<List<Map<String, Object>>> containers(@PathVariable String agentId) {
        return ApiResult.ok(query.containers(agentId));
    }

    /**
     * 申请卸载口令（docs/01 §6.1 防恶意卸载）：
     * 生成 16 位随机口令经 CmdAgentControl.ARM_UNINSTALL 布防到 Agent，
     * 15 分钟内由运维在目标主机执行 alinksec-agent uninstall --token=xxx 完成卸载（一次性）。
     */
    @PostMapping("/{agentId}/uninstall-token")
    public ApiResult<Map<String, Object>> armUninstall(@PathVariable String agentId,
                                                       jakarta.servlet.http.HttpServletRequest request) {
        AuditContext.setAction(request, "uninstall_token_arm", "agent", agentId, true);
        AuditContext.setDetailSummary(request, "validForSec=900");
        Long uid = AuditContext.actorUid(request);
        if (query.detail(agentId) == null) {
            return ApiResult.error(20007, "Agent 不存在");
        }
        record ArmedToken(String token, String cmdId) {}
        ArmedToken armed = AuditContext.runCritical(auditService, request,
                "uninstall_token_arm", "agent", agentId, "validForSec=900",
                () -> {
                    byte[] buf = new byte[8];
                    RNG.nextBytes(buf);
                    String token = HexFormat.of().formatHex(buf);
                    CmdAgentControl cmd = CmdAgentControl.newBuilder()
                            .setAction(CmdAgentControl.Action.ARM_UNINSTALL)
                            .setUninstallToken(token)
                            .build();
                    String cmdId = commandService.dispatch(agentId, Command.newBuilder().setAgentControl(cmd), uid);
                    return new ArmedToken(token, cmdId);
                },
                null, ArmedToken::cmdId, null);
        return ApiResult.ok(Map.of(
                "token", armed.token(),
                "validForSec", 900,
                "usage", "alinksec-agent uninstall --token=" + armed.token()));
    }

    public record EnrollmentOptions(String name, JsonNode groupId) {
        Long targetGroup() { return groupId == null ? null : groupValue(groupId); }
    }

    @PostMapping("/enroll-token")
    public ApiResult<Map<String, Object>> createEnrollToken(@RequestParam(defaultValue = "1") int maxUses,
                                                            @RequestParam(defaultValue = "1") int validDays,
                                                            @RequestBody(required = false) EnrollmentOptions options,
                                                            HttpServletRequest request,
                                                            jakarta.servlet.http.HttpServletResponse response) {
        response.setHeader("Cache-Control", "no-store");
        Long uid = AuditContext.actorUid(request);
        Long groupId = options == null ? null : options.targetGroup();
        String summary = "maxUses=" + maxUses + ",validDays=" + validDays + (groupId == null ? "" : ",groupId=" + groupId);
        var created = AuditContext.runCritical(auditService, request,
                "enroll_token_create", "enroll_token", null, summary,
                () -> {
                    String raw = enrollTokenService.create(uid, maxUses, validDays, options == null ? null : options.name(), groupId);
                    return enrollTokenService.findByToken(raw).orElseThrow();
                }, row -> Long.toString(row.id()), null, null);
        return ApiResult.ok(Map.of(
                "id", created.id(), "token", created.token(), "maxUses", maxUses,
                "validDays", validDays, "expireAt", created.expireAt().toInstant().toEpochMilli(),
                "usage", "alinksec-agent install --server <服务端地址>:9443 --ca-file ./alinksec-ca.crt --token-stdin"));
    }

    @GetMapping("/enroll-tokens/page")
    public ApiResult<List<Map<String, Object>>> enrollTokenPage(@RequestParam(required = false) Long before,
                                                               @RequestParam(defaultValue = "false") boolean availableOnly) {
        return ApiResult.ok(enrollTokenService.listTokens(before, availableOnly, 50));
    }

    @PostMapping("/enroll-tokens/quick-install")
    public ApiResult<Map<String, Object>> quickInstall(@RequestBody(required = false) EnrollmentOptions options,
                                                      HttpServletRequest request,
                                                      jakarta.servlet.http.HttpServletResponse response) {
        response.setHeader("Cache-Control", "no-store");
        Long groupId = options == null ? null : options.targetGroup();
        var ticket = AuditContext.runCritical(auditService, request, "enroll_quick_install",
                "enroll_token", null, "maxUses=1,validMinutes=10" + (groupId == null ? "" : ",groupId=" + groupId),
                () -> enrollTokenService.quickInstall(AuditContext.actorUid(request), groupId),
                result -> result.get("id").toString(), null, null);
        return ApiResult.ok(ticket);
    }

    @PostMapping("/enroll-tokens/{id}/install-ticket")
    public ApiResult<Map<String, Object>> installTicket(@PathVariable long id, HttpServletRequest request,
                                                       jakarta.servlet.http.HttpServletResponse response) {
        response.setHeader("Cache-Control", "no-store");
        var ticket = AuditContext.runCritical(auditService, request, "enroll_install_ticket",
                "enroll_token", Long.toString(id), "tokenId=" + id,
                () -> enrollTokenService.createInstallTicket(id), null, null, null);
        return ApiResult.ok(ticket);
    }

    @PostMapping("/enroll-tokens/{id}/reveal")
    public ApiResult<Map<String, Object>> revealEnrollToken(@PathVariable long id, HttpServletRequest request,
                                                           jakarta.servlet.http.HttpServletResponse response) {
        response.setHeader("Cache-Control", "no-store");
        String token = AuditContext.runCritical(auditService, request, "enroll_token_reveal",
                "enroll_token", Long.toString(id), "tokenId=" + id,
                () -> enrollTokenService.reveal(id), null, null, null);
        return ApiResult.ok(Map.of("token", token));
    }

    @GetMapping("/enroll-tokens/{id}/agents")
    public ApiResult<List<Map<String, Object>>> registeredHosts(@PathVariable long id,
                                                              @RequestParam(defaultValue = "1") int page) {
        return ApiResult.ok(enrollTokenService.registeredHosts(id, page));
    }

    @GetMapping("/enroll-tokens")
    public ApiResult<List<Map<String, Object>>> listEnrollTokens() {
        return ApiResult.ok(enrollTokenService.listTokens());
    }

    @PostMapping("/enroll-tokens/{id}/revoke")
    public ApiResult<Map<String, Object>> revokeEnrollToken(@PathVariable long id,
                                                            jakarta.servlet.http.HttpServletRequest request) {
        Long uid = AuditContext.actorUid(request);
        AuditContext.runCritical(auditService, request,
                "enroll_token_revoke", "enroll_token", String.valueOf(id), "tokenId=" + id,
                () -> {
                    enrollTokenService.revokeToken(id, uid);
                    return Boolean.TRUE;
                },
                null, null, null);
        return ApiResult.ok(Map.of("revoked", true, "id", id));
    }

    @GetMapping("/{agentId}/identity")
    public ApiResult<Map<String, Object>> identity(@PathVariable String agentId) {
        if (identityService == null) {
            return ApiResult.error(50000, "身份服务未初始化");
        }
        Map<String, Object> detail = identityService.identityDetail(agentId);
        if (detail == null) {
            return ApiResult.error(20007, "Agent 不存在");
        }
        return ApiResult.ok(detail);
    }

    @PostMapping("/{agentId}/cert/rotate")
    public ApiResult<Map<String, Object>> rotateCert(@PathVariable String agentId,
                                                     @RequestBody(required = false) Map<String, Object> body,
                                                     jakarta.servlet.http.HttpServletRequest request) {
        if (identityService == null) {
            return ApiResult.error(50000, "身份服务未初始化");
        }
        int validMinutes = 60;
        String reason = "";
        if (body != null) {
            Object vm = body.get("validMinutes");
            if (vm instanceof Number n) {
                validMinutes = n.intValue();
            }
            Object r = body.get("reason");
            if (r != null) {
                reason = String.valueOf(r);
            }
        }
        final int minutes = validMinutes;
        final String cleanReason = reason;
        Long uid = AuditContext.actorUid(request);
        String summary = "validMinutes=" + minutes;
        AgentIdentityService.RotationReceipt receipt = AuditContext.runCritical(auditService, request,
                "agent_cert_rotate", "agent", agentId, summary,
                () -> identityService.requestCertRotation(agentId, uid, minutes, cleanReason),
                null, AgentIdentityService.RotationReceipt::commandId, null);
        return ApiResult.ok(Map.of(
                "rotationId", receipt.rotationId(),
                "commandId", receipt.commandId(),
                "deadlineMs", receipt.deadlineMs()));
    }

    @PostMapping("/{agentId}/revoke")
    public ApiResult<Map<String, Object>> revokeIdentity(@PathVariable String agentId,
                                                         @RequestBody(required = false) Map<String, Object> body,
                                                         jakarta.servlet.http.HttpServletRequest request) {
        if (identityService == null) {
            return ApiResult.error(50000, "身份服务未初始化");
        }
        String reason = body != null && body.get("reason") != null ? String.valueOf(body.get("reason")) : "manual_revoked";
        Long uid = AuditContext.actorUid(request);
        AuditContext.runCritical(auditService, request,
                "agent_identity_revoke", "agent", agentId, "revoked=true",
                () -> {
                    identityService.revokeAgent(agentId, uid, reason, () -> {
                        if (connectionRegistry != null) {
                            connectionRegistry.kick(agentId, "agent_identity_revoked");
                        }
                    });
                    return Boolean.TRUE;
                },
                null, null, null);
        return ApiResult.ok(Map.of("revoked", true, "agentId", agentId));
    }

    @PostMapping("/{agentId}/re-enroll-token")
    public ApiResult<Map<String, Object>> createRecoveryToken(@PathVariable String agentId,
                                                              @RequestBody(required = false) Map<String, Object> body,
                                                              jakarta.servlet.http.HttpServletRequest request) {
        if (identityService == null) {
            return ApiResult.error(50000, "身份服务未初始化");
        }
        int validHours = 24;
        String reason = "";
        if (body != null) {
            Object vh = body.get("validHours");
            if (vh instanceof Number n) {
                validHours = n.intValue();
            }
            Object r = body.get("reason");
            if (r != null) {
                reason = String.valueOf(r);
            }
        }
        final int hours = validHours;
        final String cleanReason = reason;
        Long uid = AuditContext.actorUid(request);
        String token = AuditContext.runCritical(auditService, request,
                "agent_recovery_token_create", "agent", agentId, "validHours=" + hours,
                () -> identityService.issueRecoveryToken(agentId, uid, hours, cleanReason),
                null, null, null);
        return ApiResult.ok(Map.of(
                "agentId", agentId,
                "token", token,
                "validHours", hours,
                "usage", "alinksec-agent re-enroll --token " + token));
    }

    /** 立即采集：CmdCollectNow（Agent 端即时全量/指定采集器） */
    @PostMapping("/{agentId}/collect")
    public ApiResult<Map<String, Object>> collectNow(@PathVariable String agentId,
                                                     jakarta.servlet.http.HttpServletRequest request) {
        com.alinksec.gateway.AuditContext.setAction(request, "host_collect_now", "agent", agentId, false);
        Long uid = request.getAttribute("uid") instanceof Number n ? n.longValue() : null;
        if (query.detail(agentId) == null) {
            return ApiResult.error(20007, "Agent 不存在");
        }
        String cmdId = commandService.dispatch(agentId,
                Command.newBuilder().setCollectNow(CmdCollectNow.getDefaultInstance()), uid);
        com.alinksec.gateway.AuditContext.setCommandId(request, cmdId);
        return ApiResult.ok(Map.of("dispatched", true));
    }

    /** 隔离主机：CmdProtectAction.ISOLATE_HOST（Agent 端断网保管理口语义） */
    @PostMapping("/{agentId}/isolate")
    public ApiResult<Map<String, Object>> isolate(@PathVariable String agentId,
                                                  jakarta.servlet.http.HttpServletRequest request) {
        Long uid = AuditContext.actorUid(request);
        String cmdId = AuditContext.runCritical(auditService, request,
                "host_isolate", "agent", agentId, null,
                () -> protectRuleService.dispatchAction(agentId, "isolate", "", "控制台手动隔离", uid),
                null, id -> id, null);
        return ApiResult.ok(Map.of("dispatched", true, "cmdId", cmdId, "isolationStatus", "isolating"));
    }

    /** 解除隔离：CmdProtectAction.RESTORE_ISOLATION */
    @PostMapping("/{agentId}/unisolate")
    public ApiResult<Map<String, Object>> unisolate(@PathVariable String agentId,
                                                    jakarta.servlet.http.HttpServletRequest request) {
        Long uid = AuditContext.actorUid(request);
        String cmdId = AuditContext.runCritical(auditService, request,
                "host_unisolate", "agent", agentId, null,
                () -> protectRuleService.dispatchAction(agentId, "restore", "", "控制台手动解除隔离", uid),
                null, id -> id, null);
        return ApiResult.ok(Map.of("dispatched", true, "cmdId", cmdId, "isolationStatus", "restoring"));
    }
}
