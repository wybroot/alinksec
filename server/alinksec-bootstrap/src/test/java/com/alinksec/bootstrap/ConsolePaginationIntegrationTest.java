package com.alinksec.bootstrap;

import com.alinksec.gateway.rest.FixController;
import com.alinksec.gateway.rest.HostsController;
import com.alinksec.gateway.rest.RestExceptionHandler;
import com.alinksec.gateway.rest.VirusController;
import com.alinksec.gateway.rest.VulnController;
import com.alinksec.service.command.CommandService;
import com.alinksec.service.config.AlinkSecProperties;
import com.alinksec.service.config.DatabaseDialect;
import com.alinksec.service.download.AgentDownloadTokenService;
import com.alinksec.service.enroll.EnrollTokenService;
import com.alinksec.service.fix.FixTaskService;
import com.alinksec.service.fix.PatchRepoService;
import com.alinksec.service.protect.ProtectRuleService;
import com.alinksec.service.query.FixQueryService;
import com.alinksec.service.query.HostQueryService;
import com.alinksec.service.query.VirusQueryService;
import com.alinksec.service.query.VulnQueryService;
import com.alinksec.service.scan.ScanTaskService;
import com.alinksec.service.virus.VirusActionService;
import com.alinksec.service.virus.VirusDbService;
import com.alinksec.service.virus.VirusTaskService;
import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.mockito.Mockito.mock;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 控制台分页、总数返回头、任务前缀筛选与异常参数钳位集成测试（BKL-038）。
 */
class ConsolePaginationIntegrationTest {

    @TempDir
    Path root;

    HikariDataSource pool;
    JdbcTemplate jdbc;
    MockMvc mockMvc;

    String prefix;
    String agentId;
    final List<Long> scanTaskIds = new ArrayList<>();
    final List<Long> virusTaskIds = new ArrayList<>();
    final List<Long> fixTaskIds = new ArrayList<>();

    @BeforeEach
    void setup() throws Exception {
        boolean pg = "postgres".equals(System.getProperty("alinksec.integration.database"));
        var cfg = new HikariConfig();
        cfg.setJdbcUrl(pg ? System.getenv("ALINKSEC_INTEGRATION_PG_URL") : "jdbc:sqlite:" + root.resolve("console-pagination.db"));
        if (pg) {
            cfg.setUsername(System.getenv("ALINKSEC_INTEGRATION_PG_USER"));
            cfg.setPassword(System.getenv("ALINKSEC_INTEGRATION_PG_PASSWORD"));
        } else {
            cfg.addDataSourceProperty("transaction_mode", "IMMEDIATE");
            cfg.addDataSourceProperty("busy_timeout", 10000);
            cfg.addDataSourceProperty("foreign_keys", true);
        }
        cfg.setMaximumPoolSize(2);
        cfg.setMinimumIdle(1);
        pool = new HikariDataSource(cfg);
        if (!pg) {
            new SqliteDatabaseConfiguration.SqliteMigrationBeanPostProcessor()
                    .postProcessAfterInitialization(pool, "dataSource");
        }
        jdbc = new JdbcTemplate(pool);
        var props = new AlinkSecProperties();
        props.getDatabase().setType(pg ? "postgres" : "sqlite");
        var dialect = new DatabaseDialect(props);

        var hostsController = new HostsController(
                new HostQueryService(jdbc),
                mock(CommandService.class),
                mock(ProtectRuleService.class),
                mock(EnrollTokenService.class));
        var fixController = new FixController(
                mock(FixTaskService.class),
                new FixQueryService(jdbc),
                mock(PatchRepoService.class),
                mock(AgentDownloadTokenService.class));
        var vulnController = new VulnController(
                new VulnQueryService(jdbc),
                mock(ScanTaskService.class));
        var virusController = new VirusController(
                new VirusQueryService(jdbc, dialect),
                mock(VirusTaskService.class),
                mock(VirusActionService.class),
                mock(VirusDbService.class),
                mock(AgentDownloadTokenService.class));

        mockMvc = MockMvcBuilders.standaloneSetup(hostsController, fixController, vulnController, virusController)
                .setControllerAdvice(new RestExceptionHandler())
                .build();

        prefix = "bkl038-" + UUID.randomUUID().toString().substring(0, 8);
        agentId = prefix + "-host";
        jdbc.update("INSERT INTO t_agent(agent_id, hostname, ip, os_type, status) VALUES(?, ?, '192.0.2.38', 1, 1)",
                agentId, prefix + "-host");
    }

    @AfterEach
    void cleanup() {
        if (jdbc != null) {
            jdbc.update("DELETE FROM t_virus_finding WHERE agent_id = ?", agentId);
            for (Long id : virusTaskIds) {
                jdbc.update("DELETE FROM t_virus_scan_task WHERE id = ?", id);
            }
            jdbc.update("DELETE FROM t_port_finding WHERE agent_id = ?", agentId);
            jdbc.update("DELETE FROM t_weakpwd_finding WHERE agent_id = ?", agentId);
            for (Long id : scanTaskIds) {
                jdbc.update("DELETE FROM t_scan_task WHERE id = ?", id);
            }
            for (Long id : fixTaskIds) {
                jdbc.update("DELETE FROM t_fix_task WHERE id = ?", id);
            }
            jdbc.update("DELETE FROM t_asset_software WHERE agent_id = ?", agentId);
            jdbc.update("DELETE FROM t_asset_process WHERE agent_id = ?", agentId);
            jdbc.update("DELETE FROM t_agent WHERE agent_id = ?", agentId);
        }
        if (pool != null) {
            pool.close();
        }
    }

    @Test
    void hostSoftwareReturnsTotalHeaderFiltersAndClampsBounds() throws Exception {
        for (int i = 1; i <= 5; i++) {
            String pkg = (i <= 3 ? "openssl-" : "curl-") + i;
            jdbc.update("INSERT INTO t_asset_software(agent_id, name, version, source, architecture) VALUES(?, ?, '1.0', 'dpkg', 'amd64')",
                    agentId, pkg);
        }
        jdbc.update("INSERT INTO t_asset_process(agent_id, pid, name, rss_bytes) VALUES(?, 101, 'sshd', 1024)", agentId);
        jdbc.update("INSERT INTO t_asset_process(agent_id, pid, name, rss_bytes) VALUES(?, 102, 'nginx', 2048)", agentId);

        mockMvc.perform(get("/api/hosts/{id}", agentId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code", is(0)))
                .andExpect(jsonPath("$.data.software_count", is(5)))
                .andExpect(jsonPath("$.data.process_count", is(2)));

        mockMvc.perform(get("/api/hosts/{id}/software", agentId).param("page", "2").param("size", "2"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Total-Count", "5"))
                .andExpect(jsonPath("$.data", hasSize(2)))
                .andExpect(jsonPath("$.data[0].name", is("openssl-1")));

        mockMvc.perform(get("/api/hosts/{id}/software", agentId).param("keyword", "OPENSSL").param("page", "2").param("size", "2"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Total-Count", "3"))
                .andExpect(jsonPath("$.data", hasSize(1)))
                .andExpect(jsonPath("$.data[0].name", is("openssl-3")));

        mockMvc.perform(get("/api/hosts/{id}/software", agentId).param("page", "-3").param("size", "-1"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Total-Count", "5"))
                .andExpect(jsonPath("$.data", hasSize(1)));
    }

    @Test
    void fixTasksFilterByTaskNoPrefixAcrossPages() throws Exception {
        for (int i = 1; i <= 4; i++) {
            long id = jdbc.queryForObject("""
                    INSERT INTO t_fix_task(task_no, name, type, scope, targets, status)
                    VALUES(?, ?, 2, '{}', '[]', 0) RETURNING id
                    """, Long.class, "WU-" + prefix + "-" + i, "Windows Update " + i);
            fixTaskIds.add(id);
        }
        for (int i = 1; i <= 6; i++) {
            long id = jdbc.queryForObject("""
                    INSERT INTO t_fix_task(task_no, name, type, scope, targets, status)
                    VALUES(?, ?, 1, '{}', '[]', 0) RETURNING id
                    """, Long.class, "FX-" + prefix + "-" + i, "Config Fix " + i);
            fixTaskIds.add(id);
        }

        mockMvc.perform(get("/api/fix/tasks").param("taskNoPrefix", "WU-" + prefix).param("page", "1").param("size", "2"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.total", is(4)))
                .andExpect(jsonPath("$.data.list", hasSize(2)))
                .andExpect(jsonPath("$.data.list[0].task_no", is("WU-" + prefix + "-4")));

        mockMvc.perform(get("/api/fix/tasks").param("taskNoPrefix", "WU-" + prefix).param("page", "2").param("size", "2"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.total", is(4)))
                .andExpect(jsonPath("$.data.list", hasSize(2)))
                .andExpect(jsonPath("$.data.list[0].task_no", is("WU-" + prefix + "-2")))
                .andExpect(jsonPath("$.data.list[1].task_no", is("WU-" + prefix + "-1")));

        mockMvc.perform(get("/api/fix/tasks").param("taskNoPrefix", "WU-" + prefix).param("page", "0").param("size", "0"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.total", is(4)))
                .andExpect(jsonPath("$.data.list", hasSize(1)));
    }

    @Test
    void vulnWeakpwdPortAndVirusEndpointsPaginateAndClamp() throws Exception {
        long scanTaskA = jdbc.queryForObject("""
                INSERT INTO t_scan_task(task_no, name, type, scope, status, progress)
                VALUES(?, 'scan-a', 1, '{}', 2, 100) RETURNING id
                """, Long.class, prefix + "-scan-1");
        long scanTaskB = jdbc.queryForObject("""
                INSERT INTO t_scan_task(task_no, name, type, scope, status, progress)
                VALUES(?, 'scan-b', 1, '{}', 2, 100) RETURNING id
                """, Long.class, prefix + "-scan-2");
        long scanTaskC = jdbc.queryForObject("""
                INSERT INTO t_scan_task(task_no, name, type, scope, status, progress)
                VALUES(?, 'scan-c', 1, '{}', 2, 100) RETURNING id
                """, Long.class, prefix + "-scan-3");
        scanTaskIds.addAll(List.of(scanTaskA, scanTaskB, scanTaskC));

        for (int i = 1; i <= 3; i++) {
            jdbc.update("""
                    INSERT INTO t_weakpwd_finding(task_id, agent_id, account, type, remark, status)
                    VALUES(?, ?, ?, 'system_weak', 'dict match', 0)
                    """, scanTaskA, agentId, "user" + i);
            jdbc.update("""
                    INSERT INTO t_port_finding(task_id, agent_id, port, protocol, process, service, risky, risky_reason)
                    VALUES(?, ?, ?, 'tcp', ?, ?, ?, ?)
                    """, scanTaskA, agentId, 8000 + i, "svc" + i, i <= 2 ? "redis" : "nginx", i <= 2, i <= 2 ? "exposed" : "");
        }

        mockMvc.perform(get("/api/vuln/weakpwds").param("page", "2").param("size", "2"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.total", is(3)))
                .andExpect(jsonPath("$.data.list", hasSize(1)));

        mockMvc.perform(get("/api/vuln/ports").param("agentId", agentId).param("risky", "true").param("keyword", "redis").param("page", "2").param("size", "1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.total", is(2)))
                .andExpect(jsonPath("$.data.list", hasSize(1)));

        mockMvc.perform(get("/api/vuln/tasks").param("page", "2").param("size", "2"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.total", is(3)))
                .andExpect(jsonPath("$.data.list", hasSize(1)));

        for (int i = 1; i <= 3; i++) {
            long vt = jdbc.queryForObject("""
                    INSERT INTO t_virus_scan_task(task_no, name, mode, scope, status, progress)
                    VALUES(?, ?, 1, '{}', 2, 100) RETURNING id
                    """, Long.class, prefix + "-vt-" + i, "vt-" + i);
            virusTaskIds.add(vt);
            jdbc.update("""
                    INSERT INTO t_virus_finding(task_id, agent_id, path, name, sha256, size, engine, severity, action_taken, status)
                    VALUES(?, ?, ?, ?, ?, 128, 'builtin', 3, 'alert_only', 0)
                    """, vt, agentId, "/tmp/sample-" + i, "Sample." + i, String.valueOf(i).repeat(64));
        }

        mockMvc.perform(get("/api/virus/findings").param("agentId", agentId).param("status", "0").param("page", "2").param("size", "2"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.total", is(3)))
                .andExpect(jsonPath("$.data.list", hasSize(1)));

        mockMvc.perform(get("/api/virus/tasks").param("page", "-2").param("size", "0"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.total", is(3)))
                .andExpect(jsonPath("$.data.list", hasSize(1)));
    }
}
