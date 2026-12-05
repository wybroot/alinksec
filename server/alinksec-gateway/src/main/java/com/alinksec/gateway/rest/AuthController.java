package com.alinksec.gateway.rest;

import com.alinksec.common.util.JwtUtil;
import com.alinksec.common.web.ApiResult;
import com.alinksec.gateway.AuditContext;
import com.alinksec.service.audit.AuditService;
import com.alinksec.service.user.UserService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * 管理端登录（JWT，12h 有效）。
 */
@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private static final long TOKEN_TTL_SECONDS = 12 * 3600;

    private final UserService userService;
    private final JwtSecretHolder secretHolder;
    private final LoginAttemptLimiter loginAttempts;
    private volatile AuditService auditService;

    public AuthController(UserService userService, JwtSecretHolder secretHolder, LoginAttemptLimiter loginAttempts) {
        this.userService = userService;
        this.secretHolder = secretHolder;
        this.loginAttempts = loginAttempts;
    }

    @Autowired(required = false)
    public void setAuditService(AuditService auditService) {
        this.auditService = auditService;
    }

    @PostMapping("/login")
    public ApiResult<Map<String, Object>> login(@RequestBody Map<String, String> body,
                                                HttpServletRequest request) {
        String username = body.getOrDefault("username", "");
        String password = body.getOrDefault("password", "");
        if (username==null || password==null || username.isBlank() || username.length()>64 || password.isBlank() || password.getBytes(java.nio.charset.StandardCharsets.UTF_8).length>72) {
            return ApiResult.error(10001, "用户名或密码不能为空");
        }
        String sourceIp = clientIp(request);
        if (!loginAttempts.isAllowed(sourceIp)) {
            return ApiResult.error(42901, "登录尝试过于频繁，请稍后再试");
        }
        var profile = userService.login(username, password, sourceIp);
        if (profile.isEmpty()) {
            loginAttempts.recordFailure(sourceIp);
            return ApiResult.error(40101, "用户名或密码错误");
        }
        loginAttempts.recordSuccess(sourceIp);
        var p = profile.get();
        String token = JwtUtil.sign(secretHolder.secret(), Map.of(
                "uid", p.id(), "username", p.username(), "role", p.roleName(), "sid", userService.createSession(p,TOKEN_TTL_SECONDS)),
                TOKEN_TTL_SECONDS);
        return ApiResult.ok(Map.of(
                "token", token,
                "user", Map.of(
                        "id", p.id(),
                        "username", p.username(),
                        "realName", p.realName() == null ? p.username() : p.realName(),
                        "role", p.roleName())));
    }

    @PostMapping("/logout")
    public ApiResult<Void> logout(HttpServletRequest request) {
        userService.logout(String.valueOf(request.getAttribute("sid")),((Number)request.getAttribute("uid")).longValue());
        userService.audit(null, String.valueOf(request.getAttribute("username")), "logout",
                clientIp(request));
        return ApiResult.ok();
    }

    @PostMapping("/password")
    public ApiResult<Void> password(@RequestBody Map<String,String> body,HttpServletRequest request){
        long uid = ((Number)request.getAttribute("uid")).longValue();
        userService.changePassword(uid,body.get("oldPassword"),body.get("password"));
        AuditContext.setAction(request, "password_changed", "user", String.valueOf(uid), true);
        AuditContext.markRecorded(request);
        return ApiResult.ok();
    }

    @PostMapping("/sessions/revoke-all")
    public ApiResult<Map<String, Object>> revokeAllSessions(HttpServletRequest request) {
        String detail = "previousSecretActive=" + secretHolder.hasPreviousSecret();
        int revoked = AuditContext.runCritical(auditService, request,
                "jwt_sessions_revoke_all", "auth", "all", detail,
                userService::revokeAllSessions,
                null, null, null);
        return ApiResult.ok(Map.of(
                "revokedSessions", revoked,
                "previousSecretActive", secretHolder.hasPreviousSecret()));
    }

    private static String clientIp(HttpServletRequest request) {
        String xff = request.getHeader("X-Forwarded-For");
        return xff != null && !xff.isBlank() ? xff.split(",")[0].trim() : request.getRemoteAddr();
    }
}
