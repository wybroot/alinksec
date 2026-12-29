package com.alinksec.bootstrap;

import com.alinksec.common.util.JwtUtil;
import com.alinksec.gateway.AuditFilter;
import com.alinksec.gateway.channel.ConnectionRegistry;
import com.alinksec.gateway.rest.AuthController;
import com.alinksec.gateway.rest.HostsController;
import com.alinksec.gateway.rest.JwtAuthInterceptor;
import com.alinksec.gateway.rest.JwtSecretHolder;
import com.alinksec.gateway.rest.RestExceptionHandler;
import com.alinksec.gateway.server.GrpcServerLifecycle;
import com.alinksec.proto.AgentChannelGrpc;
import com.alinksec.proto.CmdAgentControl;
import com.alinksec.proto.Command;
import com.alinksec.proto.EnrollRequest;
import com.alinksec.proto.EnrollResponse;
import com.alinksec.proto.EnrollServiceGrpc;
import com.alinksec.proto.HostInfo;
import com.alinksec.proto.OsType;
import com.alinksec.proto.RenewCertRequest;
import com.alinksec.proto.RenewCertResponse;
import com.alinksec.proto.Report;
import com.alinksec.proto.RptAck;
import com.alinksec.proto.RptHeartbeat;
import com.alinksec.service.agent.AgentEntity;
import com.alinksec.service.agent.AgentIdentityService;
import com.alinksec.service.audit.AuditPersistenceException;
import com.alinksec.service.audit.AuditService;
import com.alinksec.service.cert.CertService;
import com.alinksec.service.command.CommandRepository;
import com.alinksec.service.config.AlinkSecProperties;
import com.alinksec.service.enroll.EnrollTokenService;
import com.alinksec.service.protect.PolicyStoreService;
import com.alinksec.service.user.UserService;
import io.grpc.ManagedChannel;
import io.grpc.Server;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.netty.shaded.io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.shaded.io.grpc.netty.NettyChannelBuilder;
import io.grpc.stub.StreamObserver;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.ActiveProfilesResolver;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.io.ByteArrayInputStream;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE)
@ActiveProfiles(resolver = AgentIdentityLifecycleIntegrationTest.DatabaseProfile.class)
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class AgentIdentityLifecycleIntegrationTest {

    @TempDir
    static Path tempDir;

    @Autowired JdbcTemplate jdbc;
    @Autowired CertService certificates;
    @Autowired GrpcServerLifecycle lifecycle;
    @Autowired EnrollTokenService tokens;
    @Autowired ConnectionRegistry connections;
    @Autowired PolicyStoreService policy;
    @Autowired AgentIdentityService identityService;
    @Autowired HostsController hostsController;
    @Autowired AuthController authController;
    @Autowired JwtAuthInterceptor jwtInterceptor;
    @Autowired JwtSecretHolder jwtSecretHolder;
    @Autowired AuditService auditService;
    @Autowired UserService userService;

    private final List<ManagedChannel> channels = new ArrayList<>();
    private final List<String> agentIds = new ArrayList<>();
    private final List<String> enrollTokens = new ArrayList<>();
    private final List<String> reportIds = new ArrayList<>();
    private final List<Long> userIds = new ArrayList<>();

    private MockMvc mvc;
    private String adminJwt;

    public static class DatabaseProfile implements ActiveProfilesResolver {
        @Override
        public String[] resolve(Class<?> testClass) {
            String database = System.getProperty("alinksec.integration.database", "sqlite");
            if (!List.of("sqlite", "postgres").contains(database)) {
                throw new IllegalArgumentException("Unsupported integration database: " + database);
            }
            return new String[]{database};
        }
    }

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        boolean postgres = "postgres".equals(System.getProperty("alinksec.integration.database"));
        registry.add("spring.datasource.url", () -> postgres
                ? requiredEnvironment("ALINKSEC_INTEGRATION_PG_URL")
                : "jdbc:sqlite:" + tempDir.resolve("identity.db"));
        registry.add("spring.datasource.driver-class-name", () -> postgres
                ? "org.postgresql.Driver" : "org.sqlite.JDBC");
        registry.add("spring.datasource.username", () -> postgres
                ? requiredEnvironment("ALINKSEC_INTEGRATION_PG_USER") : "");
        registry.add("spring.datasource.password", () -> postgres
                ? requiredEnvironment("ALINKSEC_INTEGRATION_PG_PASSWORD") : "");
        registry.add("spring.datasource.hikari.maximum-pool-size", () -> 2);
        registry.add("spring.datasource.hikari.minimum-idle", () -> 1);
        registry.add("alinksec.server.port", () -> 0);
        registry.add("alinksec.server.cert-dir", () -> tempDir.resolve("certs").toString());
        registry.add("alinksec.server.web-tls-dir", () -> tempDir.resolve("web-tls").toString());
        registry.add("alinksec.server.public-host", () -> "");
        registry.add("alinksec.server.tls-sans", () -> "localhost,127.0.0.1");
        registry.add("alinksec.metrics.enabled", () -> false);
        registry.add("alinksec.signature.storage-dir", () -> tempDir.resolve("signature").toString());
        registry.add("alinksec.libraries.work-dir", () -> tempDir.resolve("libraries").toString());
        registry.add("alinksec.patch.storage-dir", () -> tempDir.resolve("patch").toString());
        registry.add("alinksec.upgrade.storage-dir", () -> tempDir.resolve("upgrade").toString());
        registry.add("ALINKSEC_BOOTSTRAP_ADMIN_PASSWORD", () -> "");
        registry.add("ALINKSEC_BOOTSTRAP_ENROLL_TOKEN", () -> "");
        registry.add("ALINKSEC_JWT_SECRET", () -> "integration-test-jwt-secret-primary-32");
        registry.add("ALINKSEC_JWT_PREVIOUS_SECRET", () -> "integration-test-jwt-secret-previous-32");
    }

    @BeforeEach
    void setUp() {
        String username = "id-admin-" + UUID.randomUUID().toString().substring(0, 8);
        Long uid = jdbc.queryForObject(
                "INSERT INTO t_user(username, password_hash, role_id, status) VALUES (?, ?, 1, 1) RETURNING id",
                Long.class, username, new BCryptPasswordEncoder().encode("StrongPassword#2026"));
        assertNotNull(uid);
        userIds.add(uid);
        var profile = userService.login(username, "StrongPassword#2026", "127.0.0.1").orElseThrow();
        String sid = userService.createSession(profile, 3600);
        adminJwt = JwtUtil.sign(jwtSecretHolder.secret(),
                Map.of("uid", uid, "username", username, "role", "admin", "sid", sid), 3600);

        mvc = MockMvcBuilders.standaloneSetup(hostsController, authController)
                .setControllerAdvice(new RestExceptionHandler())
                .addInterceptors(jwtInterceptor)
                .addFilters(new AuditFilter(auditService))
                .build();
    }

    @AfterEach
    void tearDown() throws Exception {
        for (ManagedChannel channel : channels) {
            channel.shutdownNow();
            assertTrue(channel.awaitTermination(5, TimeUnit.SECONDS));
        }
        channels.clear();
        await(() -> connections.onlineCount() == 0);
        for (String agentId : agentIds) {
            for (String table : List.of("t_command", "t_agent_cert", "t_enroll_nonce", "t_agent")) {
                jdbc.update("DELETE FROM " + table + " WHERE agent_id = ?", agentId);
            }
        }
        for (String token : enrollTokens) {
            jdbc.update("DELETE FROM t_enroll_token WHERE token = ?", token);
        }
        for (String reportId : reportIds) {
            jdbc.update("DELETE FROM t_report_dedup WHERE report_id = ?", reportId);
        }
        for (Long uid : userIds) {
            jdbc.update("DELETE FROM t_user_session WHERE user_id = ?", uid);
            jdbc.update("DELETE FROM t_audit_log WHERE uid = ?", uid);
            jdbc.update("DELETE FROM t_user WHERE id = ?", uid);
        }
        agentIds.clear();
        enrollTokens.clear();
        reportIds.clear();
        userIds.clear();
    }

    @Test
    void rejectsMissingAndReplayedNoncesAndSupportsSafeLostResponseRetry() throws Exception {
        String token = tokens.create(null, 1, 1);
        enrollTokens.add(token);
        String machineId = "machine-retry-" + UUID.randomUUID();
        String nonce = "nonce-" + UUID.randomUUID();

        // Missing nonce rejected without consuming token
        StatusRuntimeException missing = assertThrows(StatusRuntimeException.class, () ->
                enrollment(channel(null, null)).enroll(EnrollRequest.newBuilder()
                        .setEnrollToken(token)
                        .setHost(hostInfo(machineId))
                        .build()));
        assertEquals(Status.Code.INVALID_ARGUMENT, missing.getStatus().getCode());
        assertEquals(0, jdbc.queryForObject("SELECT used_count FROM t_enroll_token WHERE token = ?", Integer.class, token));

        // First enrollment succeeds (simulate lost response on client side)
        EnrollResponse first = enrollment(channel(null, null)).enroll(EnrollRequest.newBuilder()
                .setEnrollToken(token).setNonce(nonce).setHost(hostInfo(machineId)).build());
        agentIds.add(first.getAgentId());
        assertFalse(first.getCertSerial().isBlank());
        assertEquals(1, jdbc.queryForObject("SELECT used_count FROM t_enroll_token WHERE token = ?", Integer.class, token));

        // Safe retry with identical (token, machine_id, nonce) before mTLS connection succeeds without consuming extra token
        EnrollResponse retry = enrollment(channel(null, null)).enroll(EnrollRequest.newBuilder()
                .setEnrollToken(token).setNonce(nonce).setHost(hostInfo(machineId)).build());
        assertEquals(first.getAgentId(), retry.getAgentId());
        assertNotEquals(first.getCertSerial(), retry.getCertSerial());
        assertEquals("revoked", jdbc.queryForObject(
                "SELECT status FROM t_agent_cert WHERE cert_serial = ?", String.class, first.getCertSerial()));
        assertEquals("active", jdbc.queryForObject(
                "SELECT status FROM t_agent_cert WHERE cert_serial = ?", String.class, retry.getCertSerial()));

        // Lost first cert is rejected on mTLS channel because its serial was superseded
        Stream lostStream = connect(first.getClientCert().toByteArray(), first.getClientKey().toByteArray());
        lostStream.requests.onNext(report(first.getAgentId()).setHeartbeat(RptHeartbeat.newBuilder().setIdentityContract(1)).build());
        assertEquals(Status.Code.PERMISSION_DENIED, lostStream.finished.get(5, TimeUnit.SECONDS).getCode());

        // Retry cert connects cleanly and finalizes the enrollment nonce
        Stream activeStream = connect(retry.getClientCert().toByteArray(), retry.getClientKey().toByteArray());
        heartbeat(activeStream, retry.getAgentId());
        assertEquals(1, jdbc.queryForObject(
                "SELECT identity_contract FROM t_agent WHERE agent_id = ?", Integer.class, retry.getAgentId()));

        // Replay of finalized nonce is rejected
        StatusRuntimeException replay = assertThrows(StatusRuntimeException.class, () ->
                enrollment(channel(null, null)).enroll(EnrollRequest.newBuilder()
                        .setEnrollToken(token).setNonce(nonce).setHost(hostInfo(machineId)).build()));
        assertEquals(Status.Code.INVALID_ARGUMENT, replay.getStatus().getCode());

        // Duplicate/cloned machine_id with fresh token & fresh nonce is rejected without wasting token
        String cloneToken = tokens.create(null, 1, 1);
        enrollTokens.add(cloneToken);
        StatusRuntimeException clone = assertThrows(StatusRuntimeException.class, () ->
                enrollment(channel(null, null)).enroll(EnrollRequest.newBuilder()
                        .setEnrollToken(cloneToken).setNonce("nonce-" + UUID.randomUUID()).setHost(hostInfo(machineId)).build()));
        assertEquals(Status.Code.INVALID_ARGUMENT, clone.getStatus().getCode());
        assertEquals(0, jdbc.queryForObject("SELECT used_count FROM t_enroll_token WHERE token = ?", Integer.class, cloneToken));
    }

    @Test
    void managesNamedBatchesAndOnlyOffersUsableInstallCodes() throws Exception {
        String auth = "Bearer " + adminJwt;
        var response = mvc.perform(post("/api/hosts/enroll-token").header("Authorization", auth))
                .andExpect(status().isOk()).andExpect(jsonPath("$.data.maxUses").value(1))
                .andExpect(jsonPath("$.data.validDays").value(1)).andReturn().getResponse();
        var single = com.alinksec.common.util.JsonUtils.read(response.getContentAsString()).path("data");
        String raw = single.path("token").asText();
        enrollTokens.add(raw);
        assertFalse(single.path("usage").asText().contains(raw));
        EnrollResponse host = enrollment(channel(null, null)).enroll(EnrollRequest.newBuilder()
                .setEnrollToken(raw).setNonce("nonce-" + UUID.randomUUID())
                .setHost(hostInfo("install-" + UUID.randomUUID())).build());
        agentIds.add(host.getAgentId());
        mvc.perform(get("/api/hosts/enroll-tokens/{id}/agents", single.path("id").asLong()).header("Authorization", auth))
                .andExpect(status().isOk()).andExpect(jsonPath("$.data[0].agent_id").value(host.getAgentId()));

        var batch = mvc.perform(post("/api/hosts/enroll-token?maxUses=5&validDays=3")
                        .header("Authorization", auth).contentType("application/json").content("{\"name\":\"batch A\"}"))
                .andExpect(status().isOk()).andReturn().getResponse();
        var created = com.alinksec.common.util.JsonUtils.read(batch.getContentAsString()).path("data");
        String code = created.path("token").asText();
        enrollTokens.add(code);
        String recovery = tokens.createRecoveryToken(null, host.getAgentId(), 1, null);
        enrollTokens.add(recovery);
        String page = "/api/hosts/enroll-tokens/page";
        String available = mvc.perform(get(page).param("availableOnly","true").header("Authorization", auth))
                .andExpect(status().isOk()).andExpect(jsonPath("$.data[0].note").value("batch A"))
                .andExpect(jsonPath("$.data[0].state").value("active"))
                .andExpect(jsonPath("$.data[0].max_uses").value(5))
                .andExpect(jsonPath("$.data[0].creator").isString())
                .andExpect(jsonPath("$.data[0].expireAt").value(created.path("expireAt").asLong()))
                .andReturn().getResponse().getContentAsString();
        assertFalse(available.contains(code) || available.contains(recovery.substring(0,12)) || available.contains(raw.substring(0,12)));
        mvc.perform(get(page).param("before", created.path("id").asText()).header("Authorization", auth))
                .andExpect(jsonPath("$.data[0].state").value("exhausted"));
        jdbc.update("UPDATE t_enroll_token SET expire_at=CURRENT_TIMESTAMP WHERE token=?",code);
        mvc.perform(get(page).header("Authorization", auth)).andExpect(jsonPath("$.data[1].state").value("expired"));
        mvc.perform(post("/api/hosts/enroll-token").header("Authorization", auth).contentType("application/json")
                .content("{\"name\":\"" + "x".repeat(81) + "\"}")).andExpect(status().isBadRequest());
    }

    @Test
    void enrollmentAndGroupMovesRespectManualChangesAndRollback() throws Exception {
        String auth = "Bearer " + adminJwt;
        String group = "test-" + UUID.randomUUID();
        Long id = jdbc.queryForObject("INSERT INTO t_host_group(name) VALUES (?) RETURNING id", Long.class, group);
        String path = "/api/hosts/groups/members";
        try {
            String payload = "{\"groupId\":" + id + "}";
            var quick = mvc.perform(post("/api/hosts/enroll-tokens/quick-install").header("Authorization", auth)
                            .contentType("application/json").content(payload)).andExpect(status().isOk())
                    .andReturn().getResponse();
            var ticket = com.alinksec.common.util.JsonUtils.read(quick.getContentAsString()).path("data");
            enrollTokens.add(tokens.reveal(ticket.path("id").asLong()));
            String code = tokens.create(null, 2, 1, "group", id);
            enrollTokens.add(code);
            mvc.perform(get("/api/hosts/enroll-tokens/page").header("Authorization", auth))
                    .andExpect(jsonPath("$.data[0].group_name").value(group))
                    .andExpect(jsonPath("$.data[1].group_id").value(id.intValue()));
            var client = enrollment(channel(null, null));
            var requests = new ArrayList<EnrollRequest>();
            for (String credential : List.of(code, ticket.path("ticket").asText())) {
                var req = EnrollRequest.newBuilder().setEnrollToken(credential).setNonce("nonce-" + UUID.randomUUID())
                        .setHost(hostInfo("group-" + UUID.randomUUID())).build();
                requests.add(req);
                agentIds.add(client.enroll(req).getAgentId());
            }
            var ordered = agentIds.stream().sorted().toList();
            String a = "{\"agentId\":\"" + ordered.get(0) + "\",\"groupId\":" + id + "}";
            String b = "{\"agentId\":\"" + ordered.get(1) + "\",\"groupId\":" + id + "}";
            String both = "{\"groupId\":null,\"members\":[" + a + "," + b + "]}";
            for (String invalid : List.of(both.replace(b, b.replace(":" + id, ":null")),
                    both.replace(b, a), both.replaceFirst("\"groupId\":null,", ""),
                    both.replace(":null", ":1.5"), both.replace(":null", ":9223372036854775807"))) {
                mvc.perform(put(path).header("Authorization", auth).contentType("application/json").content(invalid))
                        .andExpect(status().isBadRequest());
                assertEquals(2, jdbc.queryForObject("SELECT count(*) FROM t_agent WHERE group_id=?", Integer.class, id));
            }
            mvc.perform(put(path).header("Authorization", auth).contentType("application/json").content(both))
                    .andExpect(status().isOk()).andExpect(jsonPath("$.data").value(2));
            assertEquals(agentIds.getFirst(), client.enroll(requests.getFirst()).getAgentId());
            mvc.perform(get("/api/hosts").param("groupId", "0").param("keyword", ordered.getFirst())
                            .header("Authorization", auth)).andExpect(jsonPath("$.data.total").value(1));
            mvc.perform(delete("/api/hosts/groups/" + id).header("Authorization", auth)).andExpect(status().isBadRequest());
            tokens.revokeToken(tokens.findByToken(code).orElseThrow().id(), null);
            mvc.perform(delete("/api/hosts/groups/" + id).header("Authorization", auth)).andExpect(status().isOk());
            assertEquals(null, tokens.findByToken(code).orElseThrow().groupId());
            assertThrows(IllegalArgumentException.class, () -> tokens.create(null, 1, 1, "missing", id));
        } finally {
            jdbc.update("UPDATE t_agent SET group_id=NULL WHERE group_id=?", id);
            jdbc.update("UPDATE t_enroll_token SET group_id=NULL WHERE group_id=?", id);
            jdbc.update("DELETE FROM t_host_group WHERE id=?", id);
        }
    }

    @Test
    void singleCommandFollowsBatchLimitAndQuickInstallOnlyAllowsOneHost() throws Exception {
        String code = tokens.create(null, 2, 1);
        enrollTokens.add(code);
        var record = tokens.findByToken(code).orElseThrow();
        var batch = tokens.createInstallTicket(record.id());
        assertEquals(record.expireAt().toInstant().toEpochMilli(), batch.get("expireAt"));
        var quick = mvc.perform(post("/api/hosts/enroll-tokens/quick-install")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk()).andReturn().getResponse();
        var single = com.alinksec.common.util.JsonUtils.read(quick.getContentAsString()).path("data");
        long singleId = single.path("id").asLong();
        enrollTokens.add(tokens.reveal(singleId));
        assertEquals(1, single.path("maxUses").asInt());
        long ttl = single.path("expireAt").asLong() - System.currentTimeMillis();
        assertTrue(ttl > 540000 && ttl <= 600000);
        var client = enrollment(channel(null, null));
        for (int limit : List.of(1, 2)) {
            String ticket = limit == 1 ? single.path("ticket").asText() : (String) batch.get("ticket");
            long id = limit == 1 ? singleId : record.id();
            for (int i = 0; i <= limit; i++) {
                var request = EnrollRequest.newBuilder().setEnrollToken(ticket).setNonce("nonce-" + UUID.randomUUID())
                        .setHost(hostInfo("reuse-" + UUID.randomUUID())).build();
                if (i == limit) {
                    assertThrows(StatusRuntimeException.class, () -> client.enroll(request));
                } else {
                    agentIds.add(client.enroll(request).getAgentId());
                }
            }
            assertEquals(limit, tokens.registeredHosts(id, 1).size());
            assertThrows(IllegalArgumentException.class, () -> tokens.reveal(id));
            assertThrows(IllegalArgumentException.class, () -> tokens.createInstallTicket(id));
        }
    }

    @Test
    void issuesInstallCommandsAgainstLiveBatches() throws Exception {
        String auth = "Bearer " + adminJwt;
        String code = tokens.create(null, 3, 1);
        enrollTokens.add(code);
        long id = tokens.findByToken(code).orElseThrow().id();
        String path = "/api/hosts/enroll-tokens/" + id;
        var reveal = mvc.perform(post(path + "/reveal").header("Authorization", auth))
                .andExpect(status().isOk()).andReturn().getResponse();
        assertTrue(reveal.getContentAsString().contains(code));
        assertEquals("no-store", reveal.getHeader("Cache-Control"));
        var issued = mvc.perform(post(path + "/install-ticket").header("Authorization", auth))
                .andExpect(status().isOk()).andReturn().getResponse();
        assertFalse(issued.getContentAsString().contains(code));
        assertEquals("no-store", issued.getHeader("Cache-Control"));
        var data = com.alinksec.common.util.JsonUtils.read(issued.getContentAsString()).path("data");
        String ticket = data.path("ticket").asText();
        assertTrue(ticket.startsWith("INSTALL-"));
        assertEquals(0, tokens.findByToken(code).orElseThrow().usedCount());
        var request = EnrollRequest.newBuilder().setEnrollToken(ticket).setNonce("nonce-" + UUID.randomUUID())
                .setHost(hostInfo("ticket-" + UUID.randomUUID())).build();
        var client = enrollment(channel(null, null));
        var agent = client.enroll(request);
        agentIds.add(agent.getAgentId());
        assertEquals(agent.getAgentId(), client.enroll(request).getAgentId());
        assertThrows(StatusRuntimeException.class, () -> client.enroll(request.toBuilder()
                .setNonce("nonce-" + UUID.randomUUID()).build()));
        assertEquals(1, tokens.registeredHosts(id, 1).size());
        assertEquals(1, tokens.findByToken(code).orElseThrow().usedCount());
        var next = request.toBuilder().setEnrollToken((String) tokens.createInstallTicket(id).get("ticket"))
                .setNonce("nonce-" + UUID.randomUUID()).setHost(hostInfo("ticket-" + UUID.randomUUID())).build();
        jdbc.update("UPDATE t_enroll_install_ticket SET expires_at_ms=0 WHERE token_id=?", id);
        assertThrows(StatusRuntimeException.class, () -> client.enroll(next));
        var outstanding = next.toBuilder().setEnrollToken((String) tokens.createInstallTicket(id).get("ticket")).build();
        tokens.revokeToken(id, null);
        assertThrows(StatusRuntimeException.class, () -> client.enroll(outstanding));
        assertEquals(1, tokens.findByToken(code).orElseThrow().usedCount());
        String recovery = tokens.createRecoveryToken(null, agent.getAgentId(), 1, null);
        enrollTokens.add(recovery);
        for (long blocked : List.of(id, tokens.findByToken(recovery).orElseThrow().id())) {
            for (String action : List.of("install-ticket", "reveal")) {
                mvc.perform(post("/api/hosts/enroll-tokens/" + blocked + "/" + action)
                        .header("Authorization", auth)).andExpect(status().isBadRequest());
            }
        }
    }

    @Test
    void listsMaskedEnrollTokensAndRevokesActiveToken() throws Exception {
        String rawToken = tokens.create(null, 5, 3);
        enrollTokens.add(rawToken);
        Long tokenId = jdbc.queryForObject("SELECT id FROM t_enroll_token WHERE token = ?", Long.class, rawToken);
        assertNotNull(tokenId);

        String body = mvc.perform(get("/api/hosts/enroll-tokens")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        assertFalse(body.contains(rawToken), "Token listing must never expose raw enroll token");
        assertTrue(body.contains(rawToken.substring(0, 12) + "..."));

        mvc.perform(post("/api/hosts/enroll-tokens/{id}/revoke", tokenId)
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.revoked").value(true));

        StatusRuntimeException denied = assertThrows(StatusRuntimeException.class, () ->
                enrollment(channel(null, null)).enroll(EnrollRequest.newBuilder()
                        .setEnrollToken(rawToken).setNonce("nonce-" + UUID.randomUUID())
                        .setHost(hostInfo("machine-revoked-" + UUID.randomUUID())).build()));
        assertEquals(Status.Code.INVALID_ARGUMENT, denied.getStatus().getCode());
    }

    @Test
    void rotatesCertificateViaCsrAndInvalidatesSupersededSerial() throws Exception {
        // Legacy host (identity_contract=0) must be rejected when requesting online cert rotation
        EnrollResponse legacy = enrollNew("machine-legacy-" + UUID.randomUUID());
        Stream legacyStream = connect(legacy.getClientCert().toByteArray(), legacy.getClientKey().toByteArray());
        legacyStream.requests.onNext(report(legacy.getAgentId()).setHeartbeat(
                RptHeartbeat.newBuilder().setAgentVersion("legacy").setPolicyVersion(policy.currentVersion()).setIdentityContract(0)).build());
        await(() -> jdbc.queryForObject("SELECT status FROM t_agent WHERE agent_id = ?", Short.class, legacy.getAgentId()) == AgentEntity.STATUS_ONLINE);

        mvc.perform(post("/api/hosts/{agentId}/cert/rotate", legacy.getAgentId())
                        .header("Authorization", "Bearer " + adminJwt)
                        .contentType("application/json").content("{}"))
                .andExpect(status().isBadRequest());

        // Capable host (identity_contract=1) completes full online CSR rotation and promotes on reconnect
        EnrollResponse agent = enrollNew("machine-rot-" + UUID.randomUUID());
        Stream stream1 = connect(agent.getClientCert().toByteArray(), agent.getClientKey().toByteArray());
        heartbeat(stream1, agent.getAgentId());

        String rotateResp = mvc.perform(post("/api/hosts/{agentId}/cert/rotate", agent.getAgentId())
                        .header("Authorization", "Bearer " + adminJwt)
                        .contentType("application/json")
                        .content("{\"validMinutes\":30,\"reason\":\"scheduled_rotation\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.rotationId").isNotEmpty())
                .andReturn().getResponse().getContentAsString();
        String rotationId = com.alinksec.common.util.JsonUtils.read(rotateResp).path("data").path("rotationId").asText();

        Command cmd = stream1.nextCommand();
        assertTrue(cmd.hasAgentControl());
        assertEquals(CmdAgentControl.Action.ROTATE_CERT, cmd.getAgentControl().getAction());
        assertEquals(rotationId, cmd.getAgentControl().getRotationId());

        // Agent generates EC P-256 keypair + CSR locally and calls RenewCert over mTLS
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair newKp = kpg.generateKeyPair();
        byte[] csrPem = buildCsrPem("spoofed-subject", newKp);

        EnrollServiceGrpc.EnrollServiceBlockingStub mtlsEnroll = enrollment(
                channel(agent.getClientCert().toByteArray(), agent.getClientKey().toByteArray()));
        RenewCertResponse renewed = mtlsEnroll.renewCert(RenewCertRequest.newBuilder()
                .setAgentId(agent.getAgentId())
                .setRotationId(rotationId)
                .setCsrPem(com.google.protobuf.ByteString.copyFrom(csrPem))
                .setNonce("renew-nonce-" + UUID.randomUUID())
                .build());
        assertEquals(agent.getAgentId(), renewed.getAgentId());
        assertNotEquals(agent.getCertSerial(), renewed.getCertSerial());
        assertEquals(renewed.getCertSerial(), jdbc.queryForObject(
                "SELECT pending_cert_serial FROM t_agent WHERE agent_id = ?", String.class, agent.getAgentId()));

        // Close old stream and reconnect with rotated cert -> promoted to active, old cert superseded
        stream1.requests.onNext(report(agent.getAgentId()).setAck(
                RptAck.newBuilder().setCmdId(cmd.getCmdId()).setStage(RptAck.Stage.DONE).setMessage("rotated")).build());
        await(() -> CommandRepository.ST_DONE == jdbc.queryForObject(
                "SELECT status FROM t_command WHERE cmd_id = ?", Short.class, cmd.getCmdId()));
        stream1.requests.onCompleted();
        stream1.finished.get(5, TimeUnit.SECONDS);

        byte[] newKeyPem = toPrivateKeyPem(newKp.getPrivate());
        Stream stream2 = connect(renewed.getClientCert().toByteArray(), newKeyPem);
        heartbeat(stream2, agent.getAgentId());
        assertEquals(renewed.getCertSerial(), jdbc.queryForObject(
                "SELECT cert_serial FROM t_agent WHERE agent_id = ?", String.class, agent.getAgentId()));
        assertEquals("superseded", jdbc.queryForObject(
                "SELECT status FROM t_agent_cert WHERE cert_serial = ?", String.class, agent.getCertSerial()));

        // Old certificate serial must now be rejected on both Channel and RenewCert
        Stream staleChannel = connect(agent.getClientCert().toByteArray(), agent.getClientKey().toByteArray());
        staleChannel.requests.onNext(report(agent.getAgentId()).setHeartbeat(RptHeartbeat.newBuilder().setIdentityContract(1)).build());
        assertEquals(Status.Code.PERMISSION_DENIED, staleChannel.finished.get(5, TimeUnit.SECONDS).getCode());

        StatusRuntimeException staleRenew = assertThrows(StatusRuntimeException.class, () ->
                enrollment(channel(agent.getClientCert().toByteArray(), agent.getClientKey().toByteArray()))
                        .renewCert(RenewCertRequest.newBuilder()
                                .setAgentId(agent.getAgentId()).setRotationId(rotationId)
                                .setCsrPem(com.google.protobuf.ByteString.copyFrom(csrPem))
                                .setNonce("renew-stale-" + UUID.randomUUID()).build()));
        assertEquals(Status.Code.PERMISSION_DENIED, staleRenew.getStatus().getCode());

        mvc.perform(get("/api/hosts/{agentId}/identity", agent.getAgentId())
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.cert_serial").value(renewed.getCertSerial()))
                .andExpect(jsonPath("$.data.identity_contract").value(1));
    }

    @Test
    void revokesIdentityImmediatelyRespectsAuditAtomicityAndRecoversWithPreservedAgentId() throws Exception {
        EnrollResponse agent = enrollNew("machine-rev-" + UUID.randomUUID());
        Stream stream = connect(agent.getClientCert().toByteArray(), agent.getClientKey().toByteArray());
        heartbeat(stream, agent.getAgentId());

        // Critical audit failure must roll back revocation and keep active stream alive
        AuditService failingAudit = mock(AuditService.class);
        doThrow(new AuditPersistenceException("simulated audit failure"))
                .when(failingAudit).runCriticalChecked(any(), any());
        HostsController failingController = new HostsController(null, null, null, tokens);
        failingController.setAuditService(failingAudit);
        failingController.setIdentityService(identityService);
        failingController.setConnectionRegistry(connections);
        MockMvc failingMvc = MockMvcBuilders.standaloneSetup(failingController)
                .setControllerAdvice(new RestExceptionHandler())
                .addInterceptors(jwtInterceptor)
                .build();
        failingMvc.perform(post("/api/hosts/{agentId}/revoke", agent.getAgentId())
                        .header("Authorization", "Bearer " + adminJwt)
                        .contentType("application/json").content("{\"reason\":\"audit_fail_probe\"}"))
                .andExpect(status().isInternalServerError());
        assertEquals(AgentEntity.STATUS_ONLINE, jdbc.queryForObject(
                "SELECT status FROM t_agent WHERE agent_id = ?", Short.class, agent.getAgentId()));

        // Real revoke succeeds, kicks active stream immediately, and blocks reconnect
        mvc.perform(post("/api/hosts/{agentId}/revoke", agent.getAgentId())
                        .header("Authorization", "Bearer " + adminJwt)
                        .contentType("application/json").content("{\"reason\":\"compromised_key\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.revoked").value(true));
        assertEquals(Status.Code.PERMISSION_DENIED, stream.finished.get(5, TimeUnit.SECONDS).getCode());

        Stream reconnect = connect(agent.getClientCert().toByteArray(), agent.getClientKey().toByteArray());
        reconnect.requests.onNext(report(agent.getAgentId()).setHeartbeat(RptHeartbeat.newBuilder().setIdentityContract(1)).build());
        assertEquals(Status.Code.PERMISSION_DENIED, reconnect.finished.get(5, TimeUnit.SECONDS).getCode());

        // Issue recovery token bound to same agent_id -> recover preserving agent_id
        String recBody = mvc.perform(post("/api/hosts/{agentId}/re-enroll-token", agent.getAgentId())
                        .header("Authorization", "Bearer " + adminJwt)
                        .contentType("application/json").content("{\"validHours\":12,\"reason\":\"host_recovery\"}"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        String recToken = com.alinksec.common.util.JsonUtils.read(recBody).path("data").path("token").asText();
        assertTrue(recToken.startsWith("REENROLL-"));
        enrollTokens.add(recToken);

        String savedMachineId = jdbc.queryForObject(
                "SELECT machine_id FROM t_agent WHERE agent_id = ?", String.class, agent.getAgentId());
        EnrollResponse recovered = enrollment(channel(null, null)).enroll(EnrollRequest.newBuilder()
                .setEnrollToken(recToken).setNonce("rec-nonce-" + UUID.randomUUID())
                .setHost(hostInfo(savedMachineId)).build());
        assertEquals(agent.getAgentId(), recovered.getAgentId());
        assertNotEquals(agent.getCertSerial(), recovered.getCertSerial());

        // Old cert remains revoked; recovered cert connects cleanly
        Stream oldAfterRec = connect(agent.getClientCert().toByteArray(), agent.getClientKey().toByteArray());
        oldAfterRec.requests.onNext(report(agent.getAgentId()).setHeartbeat(RptHeartbeat.newBuilder().setIdentityContract(1)).build());
        assertEquals(Status.Code.PERMISSION_DENIED, oldAfterRec.finished.get(5, TimeUnit.SECONDS).getCode());

        Stream recoveredStream = connect(recovered.getClientCert().toByteArray(), recovered.getClientKey().toByteArray());
        heartbeat(recoveredStream, recovered.getAgentId());
        assertEquals(AgentEntity.STATUS_ONLINE, jdbc.queryForObject(
                "SELECT status FROM t_agent WHERE agent_id = ?", Short.class, recovered.getAgentId()));
    }

    @Test
    void supportsJwtGraceWindowAndRevokesAllSessionsImmediately() throws Exception {
        // JWT signed by ALINKSEC_JWT_PREVIOUS_SECRET works during grace window
        String username = jdbc.queryForObject("SELECT username FROM t_user WHERE id = ?", String.class, userIds.get(0));
        Long uid = userIds.get(0);
        String sid = userService.createSession(
                new UserService.UserProfile(uid, username, username, "admin", "{}",
                        jdbc.queryForObject("SELECT auth_version FROM t_user WHERE id = ?", Long.class, uid)),
                3600);
        String prevJwt = JwtUtil.sign("integration-test-jwt-secret-previous-32",
                Map.of("uid", uid, "username", username, "role", "admin", "sid", sid), 3600);

        mvc.perform(get("/api/hosts/enroll-tokens")
                        .header("Authorization", "Bearer " + prevJwt))
                .andExpect(status().isOk());

        // Revoke all sessions invalidates both primary and previous JWTs immediately
        mvc.perform(post("/api/auth/sessions/revoke-all")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.previousSecretActive").value(true));

        mvc.perform(get("/api/hosts/enroll-tokens")
                        .header("Authorization", "Bearer " + adminJwt))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/api/hosts/enroll-tokens")
                        .header("Authorization", "Bearer " + prevJwt))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void trustsTransitionCaCertificateDuringCaRotationWindow() throws Exception {
        Path secondCaDir = tempDir.resolve("ca-prev-fixture");
        AlinkSecProperties altProps = new AlinkSecProperties();
        altProps.getServer().setCertDir(secondCaDir.resolve("certs").toString());
        altProps.getServer().setWebTlsDir(secondCaDir.resolve("web-tls").toString());
        altProps.getServer().setTlsSans(List.of("localhost", "127.0.0.1"));
        CertService prevCaService = new CertService(altProps);
        ReflectionTestUtils.invokeMethod(prevCaService, "init");

        Path activeCertDir = Path.of(tempDir.resolve("certs").toString());
        Files.copy(secondCaDir.resolve("certs").resolve("ca.crt"), activeCertDir.resolve("ca-prev.crt"),
                java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        ReflectionTestUtils.invokeMethod(certificates, "init");
        assertEquals(2, certificates.trustedCaCerts().size());
        assertTrue(certificates.trustedCaBundlePem().contains(
                Files.readString(secondCaDir.resolve("certs").resolve("ca.crt")).trim()));

        // A client cert issued by the previous CA passes server X509TrustManager during the transition window
        var prevIssued = prevCaService.issueClientCert("legacy-ca-agent");
        var prevLeaf = (java.security.cert.X509Certificate) java.security.cert.CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(prevIssued.certPem().getBytes(StandardCharsets.UTF_8)));
        trustManagerFor(certificates.serverTrustCertificates()).checkClientTrusted(
                new java.security.cert.X509Certificate[]{prevLeaf}, "ECDHE_ECDSA");

        // Remove transition file and restore active single-CA state -> old-CA client cert is rejected
        Files.deleteIfExists(activeCertDir.resolve("ca-prev.crt"));
        ReflectionTestUtils.invokeMethod(certificates, "init");
        assertEquals(1, certificates.trustedCaCerts().size());
        assertThrows(java.security.cert.CertificateException.class, () ->
                trustManagerFor(certificates.serverTrustCertificates()).checkClientTrusted(
                        new java.security.cert.X509Certificate[]{prevLeaf}, "ECDHE_ECDSA"));
    }

    private static javax.net.ssl.X509TrustManager trustManagerFor(java.security.cert.X509Certificate[] anchors) throws Exception {
        java.security.KeyStore ks = java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType());
        ks.load(null, null);
        for (int i = 0; i < anchors.length; i++) {
            ks.setCertificateEntry("ca-" + i, anchors[i]);
        }
        javax.net.ssl.TrustManagerFactory tmf = javax.net.ssl.TrustManagerFactory.getInstance(
                javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ks);
        for (javax.net.ssl.TrustManager tm : tmf.getTrustManagers()) {
            if (tm instanceof javax.net.ssl.X509TrustManager x509Tm) {
                return x509Tm;
            }
        }
        throw new IllegalStateException("No X509TrustManager available");
    }

    private EnrollResponse enrollNew(String machineId) throws Exception {
        String token = tokens.create(null, 1, 1);
        enrollTokens.add(token);
        EnrollResponse resp = enrollment(channel(null, null)).enroll(EnrollRequest.newBuilder()
                .setEnrollToken(token)
                .setNonce("nonce-" + UUID.randomUUID())
                .setHost(hostInfo(machineId))
                .build());
        agentIds.add(resp.getAgentId());
        return resp;
    }

    private static HostInfo hostInfo(String machineId) {
        return HostInfo.newBuilder()
                .setHostname("identity-test-" + machineId.substring(0, Math.min(8, machineId.length())))
                .setMachineId(machineId)
                .setOsType(OsType.OS_LINUX)
                .setArch("amd64")
                .setAgentVersion("0.0.4")
                .build();
    }

    private EnrollServiceGrpc.EnrollServiceBlockingStub enrollment(ManagedChannel channel) {
        return EnrollServiceGrpc.newBlockingStub(channel).withDeadlineAfter(10, TimeUnit.SECONDS);
    }

    private ManagedChannel channel(byte[] certPem, byte[] keyPem) throws Exception {
        var ssl = GrpcSslContexts.forClient().trustManager(certificates.caCert());
        if (certPem != null && keyPem != null) {
            ssl.keyManager(new ByteArrayInputStream(certPem), new ByteArrayInputStream(keyPem));
        }
        Server server = (Server) ReflectionTestUtils.getField(lifecycle, "server");
        assertNotNull(server);
        ManagedChannel channel = NettyChannelBuilder.forAddress("localhost", server.getPort())
                .sslContext(ssl.build()).build();
        channels.add(channel);
        return channel;
    }

    private Stream connect(byte[] certPem, byte[] keyPem) throws Exception {
        Stream stream = new Stream();
        stream.requests = AgentChannelGrpc.newStub(channel(certPem, keyPem))
                .withDeadlineAfter(30, TimeUnit.SECONDS).channel(stream);
        return stream;
    }

    private Report.Builder report(String agentId) {
        String id = UUID.randomUUID().toString();
        reportIds.add(id);
        return Report.newBuilder().setAgentId(agentId).setReportId(id).setTs(System.currentTimeMillis());
    }

    private void heartbeat(Stream stream, String agentId) throws Exception {
        String marker = UUID.randomUUID().toString().substring(0, 20);
        long agentTime = System.currentTimeMillis() - 540_000;
        stream.requests.onNext(report(agentId).setTs(agentTime).setMetrics(com.alinksec.proto.RptMetricsBatch.newBuilder()
                .addSamples(com.alinksec.proto.MetricSample.newBuilder().setName("alinksec_mem_used_bytes")
                        .setTs(agentTime).setValue(12345))).build());
        stream.requests.onNext(report(agentId).setTs(agentTime).setHeartbeat(RptHeartbeat.newBuilder()
                .setAgentVersion(marker).setCpuUsage(12.5f).setMemUsage(63).setProcessCount(183).setUptimeSec(90061)
                .setPolicyVersion(policy.currentVersion()).setIdentityContract(1)).build());
        await(() -> marker.equals(jdbc.queryForObject(
                "SELECT agent_version FROM t_agent WHERE agent_id = ?", String.class, agentId)));
        String auth = "Bearer " + adminJwt;
        mvc.perform(get("/api/hosts").param("keyword", agentId).header("Authorization", auth))
                .andExpect(jsonPath("$.data.list[0].cpu_percent").value(12.5))
                .andExpect(jsonPath("$.data.list[0].live_process_count").value(183))
                .andExpect(jsonPath("$.data.list[0].uptime_sec").value(90061))
                .andExpect(jsonPath("$.data.summary.online").value(1));
        mvc.perform(get("/api/hosts/" + agentId).header("Authorization", auth))
                .andExpect(jsonPath("$.data.resources.sampledAt").value(agentTime))
                .andExpect(jsonPath("$.data.resources.receivedAt").isNumber())
                .andExpect(jsonPath("$.data.resources.memoryUsed").value(12345))
                .andExpect(jsonPath("$.data.samples[0].mem_percent").value(63.0));
    }

    private static byte[] buildCsrPem(String subjectDn, KeyPair kp) throws Exception {
        var csr = new JcaPKCS10CertificationRequestBuilder(new X500Name("CN=" + subjectDn), kp.getPublic())
                .build(new JcaContentSignerBuilder("SHA256withECDSA")
                        .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                        .build(kp.getPrivate()));
        StringWriter sw = new StringWriter();
        try (JcaPEMWriter pem = new JcaPEMWriter(sw)) {
            pem.writeObject(csr);
        }
        return sw.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] toPrivateKeyPem(PrivateKey key) throws Exception {
        StringWriter sw = new StringWriter();
        try (JcaPEMWriter pem = new JcaPEMWriter(sw)) {
            pem.writeObject(new org.bouncycastle.util.io.pem.PemObject("PRIVATE KEY", key.getEncoded()));
        }
        return sw.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static void await(BooleanSupplier condition) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (!condition.getAsBoolean() && System.nanoTime() < deadline) {
            Thread.sleep(20);
        }
        assertTrue(condition.getAsBoolean(), "Timed out waiting for server-side state");
    }

    private static String requiredEnvironment(String key) {
        String value = System.getenv(key);
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("PostgreSQL integration requires " + key);
        }
        return value;
    }

    private static class Stream implements StreamObserver<Command> {
        final BlockingQueue<Command> received = new LinkedBlockingQueue<>();
        final CompletableFuture<Status> finished = new CompletableFuture<>();
        StreamObserver<Report> requests;

        @Override public void onNext(Command command) { received.add(command); }
        @Override public void onError(Throwable error) { finished.complete(Status.fromThrowable(error)); }
        @Override public void onCompleted() { finished.complete(Status.OK); }

        Command nextCommand() throws Exception {
            Command command = received.poll(5, TimeUnit.SECONDS);
            assertNotNull(command, "Expected a command on the authenticated stream");
            return command;
        }
    }
}
