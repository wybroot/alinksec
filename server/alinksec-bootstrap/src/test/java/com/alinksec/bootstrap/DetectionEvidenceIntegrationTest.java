package com.alinksec.bootstrap;

import com.alinksec.common.util.JsonUtils;
import com.alinksec.proto.*;
import com.alinksec.service.command.CommandService;
import com.alinksec.service.config.*;
import com.alinksec.service.protect.PolicyStoreService;
import com.alinksec.service.query.HostQueryService;
import com.alinksec.service.query.VirusQueryService;
import com.alinksec.service.virus.*;
import com.alinksec.service.command.CommandLifecycleListener.TerminalState;
import com.zaxxer.hikari.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** Real database transactions, immutable scan evidence and acknowledged file state. */
class DetectionEvidenceIntegrationTest {
    @TempDir Path root;
    HikariDataSource pool; JdbcTemplate jdbc; TransactionTemplate tx;
    VirusTaskService tasks; VirusResultService results; VirusActionService actions; VirusCommandLifecycle lifecycle; VirusQueryService query;
    long actor,release; String a,b,version; List<Long> created=new ArrayList<>();
    Map<String,Command> commands=new ConcurrentHashMap<>();
    @BeforeEach void setup() throws Exception {
        boolean pg="postgres".equals(System.getProperty("alinksec.integration.database"));
        var cfg=new HikariConfig(); cfg.setJdbcUrl(pg?System.getenv("ALINKSEC_INTEGRATION_PG_URL"):"jdbc:sqlite:"+root.resolve("db"));
        if(pg) { cfg.setUsername(System.getenv("ALINKSEC_INTEGRATION_PG_USER")); cfg.setPassword(System.getenv("ALINKSEC_INTEGRATION_PG_PASSWORD")); }
        else { cfg.addDataSourceProperty("transaction_mode","IMMEDIATE"); cfg.addDataSourceProperty("busy_timeout",10000); cfg.addDataSourceProperty("foreign_keys",true); }
        cfg.setMaximumPoolSize(2); cfg.setMinimumIdle(1); pool=new HikariDataSource(cfg);
        if(!pg) new SqliteDatabaseConfiguration.SqliteMigrationBeanPostProcessor().postProcessAfterInitialization(pool,"dataSource");
        jdbc=new JdbcTemplate(pool); tx=new TransactionTemplate(new DataSourceTransactionManager(pool));
        var props=new AlinkSecProperties(); props.getDatabase().setType(pg?"postgres":"sqlite"); var dialect=new DatabaseDialect(props);
        actor=jdbc.queryForObject("INSERT INTO t_user(username,password_hash,role_id,status) VALUES(?,'unused',1,1) RETURNING id",Long.class,"detection-"+UUID.randomUUID());
        a="detect-a-"+UUID.randomUUID(); b="detect-b-"+UUID.randomUUID(); version="detect-"+UUID.randomUUID().toString().substring(0,24);
        for(String agent:List.of(a,b)) jdbc.update("INSERT INTO t_agent(agent_id,hostname,ip,os_type,os_version,arch,status,virus_execution_contract,virus_db_version) VALUES(?,?,?,1,'Ubuntu 24.04','amd64',1,2,?)",agent,"检测主机","192.0.2.10",version);
        release=jdbc.queryForObject("INSERT INTO t_virus_db(db_version,package_key,sha256,size,hash_count,rule_count) VALUES(?,?,'"+"a".repeat(64)+"',1,1,0) RETURNING id",Long.class,version,version+".zip");
        var command=mock(CommandService.class);
        when(command.dispatchAfterCommit(anyString(),any(Command.Builder.class),any())).thenAnswer(inv->{ String id=UUID.randomUUID().toString(); commands.put(id,((Command.Builder)inv.getArgument(1)).setCmdId(id).setIssuedAt(System.currentTimeMillis()).build()); return id; });
        var policy=new PolicyStoreService(jdbc,command); policy.init();
        tasks=new VirusTaskService(jdbc,command,dialect); results=new VirusResultService(jdbc); actions=new VirusActionService(jdbc,command,policy); lifecycle=new VirusCommandLifecycle(jdbc,results); query=new VirusQueryService(jdbc,dialect);
    }
    @AfterEach void close() {
        if(jdbc!=null) {
            for(long task:created) { jdbc.update("DELETE FROM t_virus_action_evidence WHERE finding_id IN (SELECT id FROM t_virus_finding WHERE task_id=?)",task); jdbc.update("DELETE FROM t_virus_finding WHERE task_id=?",task); jdbc.update("DELETE FROM t_virus_task_agent WHERE task_id=?",task); jdbc.update("DELETE FROM t_virus_scan_task WHERE id=?",task); }
            jdbc.update("DELETE FROM t_virus_whitelist WHERE created_by=?",actor); jdbc.update("DELETE FROM t_virus_db WHERE id=?",release);
            for(String agent:List.of(a,b)) { jdbc.update("DELETE FROM t_virus_action_evidence WHERE agent_id=?",agent); jdbc.update("DELETE FROM t_virus_finding WHERE agent_id=?",agent); jdbc.update("DELETE FROM t_agent WHERE agent_id=?",agent); }
            jdbc.update("DELETE FROM t_user WHERE id=?",actor);
            jdbc.update("UPDATE t_virus_state SET realtime_enabled=1,realtime_action='quarantine' WHERE id=1");
        }
        if(pool!=null) pool.close();
    }
    @Test void latestSignatureReceiptIsIndependentOfHeartbeatAndEarlierBusyResponses() {
        var hosts = new HostQueryService(jdbc);
        String download = UUID.randomUUID().toString();
        String busy = UUID.randomUUID().toString();
        String success = UUID.randomUUID().toString();
        String insert = """
                INSERT INTO t_command(cmd_id,agent_id,type,status,payload,result,created_at,finished_at)
                VALUES(?,?,'signature_update',?,'{}',?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)
                """;
        try {
            // The first download finished after a second command had already returned busy.
            jdbc.update(insert, download, a, 4, JsonUtils.write(Map.of("code", 0)));
            jdbc.update(insert, busy, a, 5, JsonUtils.write(Map.of("code", 2, "message", "特征库更新进行中")));
            jdbc.update("UPDATE t_command SET created_at='2025-01-01 01:00:00', finished_at='2025-01-01 01:03:00' WHERE cmd_id=?", download);
            jdbc.update("UPDATE t_command SET created_at='2025-01-01 01:01:00', finished_at='2025-01-01 01:02:00' WHERE cmd_id=?", busy);
            assertSignatureReceipt(hosts, busy, 5, 1);
            // A later check confirms the same version. Keep the older failure for auditing.
            jdbc.update(insert, success, a, 4, JsonUtils.write(Map.of("code", 0, "message",
                    JsonUtils.write(Map.of("mode", "already-current", "version", version, "downloaded_bytes", 0)))));
            assertSignatureReceipt(hosts, success, 4, 0);
            assertEquals(5, jdbc.queryForObject("SELECT status FROM t_command WHERE cmd_id=?", Integer.class, busy));
        } finally {
            jdbc.update("DELETE FROM t_command WHERE cmd_id IN (?,?,?)", download, busy, success);
        }
    }

    private void assertSignatureReceipt(HostQueryService hosts, String commandId, int status, int busy) {
        var rows = (List<?>) query.signatureHosts("synced", a, 1, 10).get("list");
        assertEquals(1, rows.size());
        var row = (Map<?,?>) rows.getFirst();
        assertEquals("synced", row.get("sync_state"));
        assertEquals(version, row.get("virus_db_version"));
        assertEquals(status, ((Number) row.get("update_status")).intValue());
        assertEquals(busy, ((Number) row.get("update_busy")).intValue());
        var latest = (Map<?,?>) hosts.detail(a).get("latest_signature_update");
        assertEquals(commandId, latest.get("cmd_id"));
        assertEquals(status, ((Number) latest.get("status")).intValue());
        assertFalse(latest.containsKey("payload"));
    }

    @Test void signatureDistributionFollowsHeartbeatRatherThanCommandOrEmptyRelease() {
        String needle = "review!_%" + UUID.randomUUID().toString().substring(0, 8);
        jdbc.update("UPDATE t_agent SET hostname=? WHERE agent_id IN (?,?)", needle, a, b);
        jdbc.update("UPDATE t_agent SET virus_db_version='older' WHERE agent_id=?", b);
        String cmd = UUID.randomUUID().toString();
        jdbc.update("INSERT INTO t_command(cmd_id,agent_id,type,status,payload) VALUES(?,?,'signature_update',4,'{}')", cmd, b);
        try {
            var stats = query.stats();
            var latest = (Map<?,?>) ((List<?>) stats.get("latestDb")).get(0);
            assertEquals(version, latest.get("db_version"));
            assertEquals(1L, ((Number) ((Map<?,?>) stats.get("distribution")).get("synced")).longValue());
            var page = query.signatureHosts("attention", needle.toUpperCase(Locale.ROOT), 1, 20);
            assertEquals(version, page.get("version"));
            assertEquals(true, page.get("usable"));
            assertEquals(1, ((Number) page.get("total")).intValue());
            var row = (Map<?,?>) ((List<?>) page.get("list")).get(0);
            assertEquals(b, row.get("agent_id"));
            assertEquals("different", row.get("sync_state"));
            assertEquals(4, ((Number) row.get("update_status")).intValue());
            assertFalse(row.containsKey("payload"));
            assertEquals(0, ((Number) row.get("update_busy")).intValue());
            jdbc.update("UPDATE t_command SET status=5,result=? WHERE cmd_id=?",
                    JsonUtils.write(Map.of("code", 2, "message", "特征库更新进行中")), cmd);
            var busy = (Map<?,?>) ((List<?>) query.signatureHosts("all", b, 1, 10).get("list")).get(0);
            assertEquals(1, ((Number) busy.get("update_busy")).intValue());
            assertFalse(busy.containsKey("result"));
            assertEquals(1, ((List<?>) query.signatureHosts("synced", a, 1, 10).get("list")).size());
            assertEquals(1, ((List<?>) query.signatureHosts("all", needle, 2, 1).get("list")).size());
            assertEquals(List.of(), query.signatureHosts("all", needle, 3, 1).get("list"));
            assertThrows(IllegalArgumentException.class, () -> query.signatureHosts("unknown", "", 1, 20));
            jdbc.update("UPDATE t_agent SET virus_db_version='' WHERE agent_id=?", b);
            assertEquals(1, ((List<?>) query.signatureHosts("missing", b, 1, 10).get("list")).size());
            jdbc.update("UPDATE t_agent SET status=2 WHERE agent_id=?", b);
            assertEquals(List.of(), query.signatureHosts("attention", needle, 1, 10).get("list"));
            assertEquals(1, ((List<?>) query.signatureHosts("offline", needle, 1, 10).get("list")).size());
            jdbc.update("UPDATE t_virus_db SET hash_count=0 WHERE id=?", release);
            var empty = query.signatureHosts("unavailable", needle, 1, 10);
            assertEquals(false, empty.get("usable"));
            assertEquals(1, ((List<?>) empty.get("list")).size());
            assertEquals(List.of(), query.signatureHosts("synced", needle, 1, 10).get("list"));
        } finally {
            jdbc.update("DELETE FROM t_command WHERE cmd_id=?", cmd);
        }
    }

    long task(List<String> agents) { long id=tx.execute(s->tasks.createTask("检测证据",agents,3,List.of("/tmp/harmless.sh"),actor)); created.add(id); return id; }
    RptVirusResult report(long task,boolean finding,RptVirusResult.Status status) {
        var r=RptVirusResult.newBuilder().setTaskId(Long.toString(task)).setMode(RptVirusResult.Mode.CUSTOM).setExecutionContract(2).setStatus(status).setDbVersion(version).setFilesScanned(1).setFilesSeen(1).setBytesRead(12).setCoverage("SHA256; internal rule head 2MiB; archives not expanded");
        if(status!=RptVirusResult.Status.COMPLETE) r.setFilesFailed(1).addIssues(VirusScanIssue.newBuilder().setPath("/tmp/missing").setCode("unreadable"));
        if(finding) r.addFindings(VirusFinding.newBuilder().setPath("/tmp/harmless.sh").setSha256("b".repeat(64)).setName("Harmless.Fixture").setSize(12).setEngine("hash").setSeverity(Severity.SEV_HIGH).setActionTaken("alert_only"));
        return r.build();
    }
    long finding(long task) { return jdbc.queryForObject("SELECT id FROM t_virus_finding WHERE task_id=?",Long.class,task); }
    String command(long finding,String action) {
        var outcome=tx.execute(s->actions.act(List.of(finding),action,actor)); return ((List<String>)outcome.get("commands")).get(0);
    }
    void receipt(String command,Map<Long,Boolean> succeeded,TerminalState terminal) {
        var items=succeeded.entrySet().stream().map(e->Map.of("finding_id",Long.toString(e.getKey()),"success",e.getValue(),"quarantine_id",e.getValue()?"c".repeat(32):"","error",e.getValue()?"":"identity_changed")).toList();
        tx.executeWithoutResult(s->lifecycle.onTerminal(a,command,terminal,JsonUtils.write(Map.of("virus_action_contract",2,"results",items))));
    }
    void clamHeartbeat(String agent,String version) {
        var d=ClamavIntegrationTest.coverage("ready");d.put("version",version);
        new ClamavService(jdbc).heartbeat(agent,RptHeartbeat.newBuilder().setClamavContract(1).setClamavStatus(JsonUtils.write(d)).build());
    }
    long clamTask(List<String> agents) {
        long id=tx.execute(s->tasks.createTask("ClamAV 测试",agents,3,List.of("/tmp"),actor,"clamav"));created.add(id);return id;
    }
    RptVirusResult clamReport(long task,String v) {
        return report(task,true,RptVirusResult.Status.COMPLETE).toBuilder().setExecutionContract(3).setScanEngine("clamav").setDbVersion(v).setCoverage("ClamAV INSTREAM of stable regular files <=20MiB; daemon archive/recursion/time limits apply; symlinks, special files, virtual/container filesystems and Agent work directory excluded; pinned reported engine version is not a complete signature corpus digest").clearFindings().addFindings(VirusFinding.newBuilder().setPath("/tmp/clam-marker").setName("Harmless.ClamFixture").setSha256("b".repeat(64)).setSize(12).setSeverity(Severity.SEV_HIGH).setEngine("clamav").setEngineVersion(v).setActionTaken("alert_only")).build();
    }
    @Test void clamavPinsPerHostVersionsWithoutBuiltinLibraryAndPreservesEvidence() throws Exception {
        String va="ClamAV 1.4.6/fixture-a",vb="ClamAV 1.4.6/fixture-b";
        clamHeartbeat(a,va);clamHeartbeat(b,vb);jdbc.update("UPDATE t_virus_db SET hash_count=0,rule_count=0 WHERE id=?",release);
        long task=clamTask(List.of(a,b));
        for(Command command:commands.values())if(command.hasVirusScan()) {
            assertEquals(3,command.getVirusScan().getExecutionContract());assertEquals("clamav",command.getVirusScan().getEngine());
            String agent=jdbc.queryForObject("SELECT agent_id FROM t_virus_task_agent WHERE command_id=?",String.class,command.getCmdId());
            assertEquals(agent.equals(a)?va:vb,command.getVirusScan().getExpectedDbVersion());
            assertNotNull(tx.execute(s->lifecycle.prepareDelivery(agent,command)));
        }
        assertThrows(IllegalArgumentException.class,()->tx.executeWithoutResult(s->results.onResult(a,report(task,true,RptVirusResult.Status.COMPLETE))));
        assertThrows(IllegalArgumentException.class,()->tx.executeWithoutResult(s->results.onResult(a,clamReport(task,vb))));
        tx.executeWithoutResult(s->results.onResult(a,clamReport(task,va)));
        tx.executeWithoutResult(s->results.onResult(b,clamReport(task,vb).toBuilder().clearFindings().build()));
        assertEquals(2,jdbc.queryForObject("SELECT status FROM t_virus_scan_task WHERE id=?",Integer.class,task));
        assertEquals("clamav",jdbc.queryForObject("SELECT engine FROM t_virus_finding WHERE task_id=?",String.class,task));
        assertTrue(JsonUtils.write(query.taskEvidence(task)).contains("expected_engine_version"));assertTrue(JsonUtils.write(query.taskEvidence(task)).contains("clamav"));
        assertFalse(JsonUtils.write(query.taskEvidence(task)).contains("report_b64"));
        String action=command(finding(task),"quarantine");receipt(action,Map.of(finding(task),true),TerminalState.DONE);
        assertEquals(1,jdbc.queryForObject("SELECT status FROM t_virus_finding WHERE task_id=?",Integer.class,task));
        capture("clamav",task);
        String directory=System.getenv("ALINKSEC_CLAMAV_BROWSER_FIXTURES");
        if(directory!=null&&!directory.isBlank()){Path dest=Path.of(directory);Files.createDirectories(dest);Files.writeString(dest.resolve("task.json"),JsonUtils.write(snapshot(task,finding(task))));}
    }
    @Test void clamavDeliveryRechecksReadinessAndVersionAndBuiltinRejectsClamav() {
        assertThrows(IllegalArgumentException.class,()->clamTask(List.of(a)));
        clamHeartbeat(a,"ClamAV 1.4.6/a");long task=clamTask(List.of(a));
        Command command=commands.values().stream().filter(Command::hasVirusScan).findFirst().orElseThrow();
        clamHeartbeat(a,"ClamAV 1.4.6/b");assertThrows(IllegalArgumentException.class,()->tx.execute(s->lifecycle.prepareDelivery(a,command)));
        clamHeartbeat(a,"ClamAV 1.4.6/a");jdbc.update("UPDATE t_clamav_status SET observed_at=1 WHERE agent_id=?",a);
        assertThrows(IllegalArgumentException.class,()->tx.execute(s->lifecycle.prepareDelivery(a,command)));
        long builtin=task(List.of(b));assertThrows(IllegalArgumentException.class,()->tx.executeWithoutResult(s->results.onResult(b,clamReport(builtin,"ClamAV 1.4.6/a"))));
        var failure=clamReport(task,"ClamAV 1.4.6/b").toBuilder().clearFindings().setFilesScanned(0).setStatus(RptVirusResult.Status.FAILED).setFilesFailed(1).addIssues(VirusScanIssue.newBuilder().setCode("clamav_version_changed")).build();
        tx.executeWithoutResult(s->results.onResult(a,failure));assertEquals(3,jdbc.queryForObject("SELECT status FROM t_virus_scan_task WHERE id=?",Integer.class,task));
    }
    void yaraHeartbeat(String agent,String version) {
        var d=YaraIntegrationTest.coverage("ready");d.put("version",version);
        new YaraService(jdbc).heartbeat(agent,RptHeartbeat.newBuilder().setYaraContract(1).setYaraStatus(JsonUtils.write(d)).build());
    }
    long yaraTask(List<String> agents) {
        long id=tx.execute(s->tasks.createTask("YARA 测试",agents,3,List.of("/tmp"),actor,"yara"));created.add(id);return id;
    }
    RptVirusResult yaraReport(long task,String v) {
        return report(task,true,RptVirusResult.Status.COMPLETE).toBuilder().setExecutionContract(4).setScanEngine("yara").setDbVersion(v).setCoverage("Native YARA isolated memory scan; exact UTF8 rule source SHA256 pinned; no includes or archive expansion").clearFindings().addFindings(VirusFinding.newBuilder().setPath("/tmp/clam-marker").setName("Harmless_YaraFixture").addMatchedRules("Harmless_YaraFixture").addMatchedRules("Harmless_SecondRule").setSha256("b".repeat(64)).setSize(12).setSeverity(Severity.SEV_HIGH).setEngine("yara").setEngineVersion(v).setActionTaken("alert_only")).build();
    }
    @Test void yaraPinsPerHostVersionsWithoutBuiltinLibraryAndPreservesEvidence() throws Exception {
        String va="YARA 4.5.8/sha256:"+"a".repeat(64),vb="YARA 4.5.8/sha256:"+"b".repeat(64);
        yaraHeartbeat(a,va);yaraHeartbeat(b,vb);jdbc.update("UPDATE t_virus_db SET hash_count=0,rule_count=0 WHERE id=?",release);
        long task=yaraTask(List.of(a,b));
        for(Command command:commands.values())if(command.hasVirusScan()) {
            assertEquals(4,command.getVirusScan().getExecutionContract());assertEquals("yara",command.getVirusScan().getEngine());
            String agent=jdbc.queryForObject("SELECT agent_id FROM t_virus_task_agent WHERE command_id=?",String.class,command.getCmdId());
            assertEquals(agent.equals(a)?va:vb,command.getVirusScan().getExpectedDbVersion());
            assertNotNull(tx.execute(s->lifecycle.prepareDelivery(agent,command)));
        }
        assertThrows(IllegalArgumentException.class,()->tx.executeWithoutResult(s->results.onResult(a,report(task,true,RptVirusResult.Status.COMPLETE))));
        assertThrows(IllegalArgumentException.class,()->tx.executeWithoutResult(s->results.onResult(a,yaraReport(task,vb))));
        assertThrows(IllegalArgumentException.class,()->tx.executeWithoutResult(s->results.onResult(a,yaraReport(task,va).toBuilder().setFindings(0,yaraReport(task,va).getFindings(0).toBuilder().clearMatchedRules()).build())));
        assertThrows(IllegalArgumentException.class,()->tx.executeWithoutResult(s->results.onResult(a,yaraReport(task,va).toBuilder().setFindings(0,yaraReport(task,va).getFindings(0).toBuilder().addMatchedRules("Harmless_YaraFixture")).build())));
        tx.executeWithoutResult(s->results.onResult(a,yaraReport(task,va)));
        tx.executeWithoutResult(s->results.onResult(b,yaraReport(task,vb).toBuilder().clearFindings().build()));
        assertEquals(2,jdbc.queryForObject("SELECT status FROM t_virus_scan_task WHERE id=?",Integer.class,task));
        assertEquals("yara",jdbc.queryForObject("SELECT engine FROM t_virus_finding WHERE task_id=?",String.class,task));
        assertTrue(JsonUtils.write(query.taskEvidence(task)).contains("expected_engine_version"));assertTrue(JsonUtils.write(query.taskEvidence(task)).contains("yara"));
        assertFalse(JsonUtils.write(query.taskEvidence(task)).contains("report_b64"));
        String action=command(finding(task),"quarantine");receipt(action,Map.of(finding(task),true),TerminalState.DONE);
        assertEquals(1,jdbc.queryForObject("SELECT status FROM t_virus_finding WHERE task_id=?",Integer.class,task));
        String initial=jdbc.queryForObject("SELECT initial_evidence FROM t_virus_finding WHERE task_id=?",String.class,task);
        assertTrue(initial.contains("Harmless_SecondRule"));
        String restore=command(finding(task),"restore");receipt(restore,Map.of(finding(task),true),TerminalState.DONE);
        assertEquals(initial,jdbc.queryForObject("SELECT initial_evidence FROM t_virus_finding WHERE task_id=?",String.class,task));
        capture("yara",task);
        String directory=System.getenv("ALINKSEC_YARA_BROWSER_FIXTURES");
        if(directory!=null&&!directory.isBlank()){Path dest=Path.of(directory);Files.createDirectories(dest);Files.writeString(dest.resolve("task.json"),JsonUtils.write(snapshot(task,finding(task))));}
    }
    @Test void yaraRealtimeRetainsValidatedMatchedRulesAndRejectsMalformedEvidence() {
        var data=new LinkedHashMap<String,Object>();
        data.put("execution_contract",2);data.put("source","realtime_guard");data.put("path","/tmp/yara-realtime");data.put("sha256","d".repeat(64));data.put("name","Harmless_YaraFixture");data.put("matched_rules",List.of("Harmless_YaraFixture","Harmless_SecondRule"));data.put("engine","yara");data.put("engine_version","YARA 4.5.8/sha256:"+"a".repeat(64));data.put("size",12);data.put("action","quarantined");data.put("quarantine_id","c".repeat(32));
        var event=RptSecurityEvent.newBuilder().setType("virus").setSeverity(Severity.SEV_HIGH).setDetail(JsonUtils.write(data)).build();
        tx.executeWithoutResult(s->results.onRealtime(a,event,"yara-realtime"));tx.executeWithoutResult(s->results.onRealtime(a,event,"yara-realtime"));
        assertEquals(1,jdbc.queryForObject("SELECT count(*) FROM t_virus_finding WHERE agent_id=?",Integer.class,a));
        assertTrue(jdbc.queryForObject("SELECT initial_evidence FROM t_virus_finding WHERE agent_id=?",String.class,a).contains("Harmless_SecondRule"));
        for(var change:List.of(Map.of("matched_rules",List.of()),Map.of("matched_rules",List.of("wrong_first")),Map.of("matched_rules",List.of("Harmless_YaraFixture","Harmless_YaraFixture")),Map.of("engine_version","YARA wrong"),Map.of("size",(20L<<20)+1))){var bad=new LinkedHashMap<>(data);bad.putAll(change);assertThrows(IllegalArgumentException.class,()->tx.executeWithoutResult(s->results.onRealtime(a,event.toBuilder().setDetail(JsonUtils.write(bad)).build(),"bad-yara")));}
    }
    @Test void yaraDeliveryRechecksReadinessAndVersionAndBuiltinRejectsYara() {
        assertThrows(IllegalArgumentException.class,()->yaraTask(List.of(a)));
        yaraHeartbeat(a,"YARA 4.5.8/sha256:"+"a".repeat(64));long task=yaraTask(List.of(a));
        Command command=commands.values().stream().filter(Command::hasVirusScan).findFirst().orElseThrow();
        yaraHeartbeat(a,"YARA 4.5.8/sha256:"+"b".repeat(64));assertThrows(IllegalArgumentException.class,()->tx.execute(s->lifecycle.prepareDelivery(a,command)));
        yaraHeartbeat(a,"YARA 4.5.8/sha256:"+"a".repeat(64));jdbc.update("UPDATE t_yara_status SET observed_at=1 WHERE agent_id=?",a);
        assertThrows(IllegalArgumentException.class,()->tx.execute(s->lifecycle.prepareDelivery(a,command)));
        long builtin=task(List.of(b));assertThrows(IllegalArgumentException.class,()->tx.executeWithoutResult(s->results.onResult(b,yaraReport(builtin,"YARA 4.5.8/sha256:"+"a".repeat(64)))));
        var failure=yaraReport(task,"YARA 4.5.8/sha256:"+"b".repeat(64)).toBuilder().clearFindings().setFilesScanned(0).setStatus(RptVirusResult.Status.FAILED).setFilesFailed(1).addIssues(VirusScanIssue.newBuilder().setCode("yara_version_changed")).build();
        tx.executeWithoutResult(s->results.onResult(a,failure));assertEquals(3,jdbc.queryForObject("SELECT status FROM t_virus_scan_task WHERE id=?",Integer.class,task));
    }
    @Test void duplicateFirstResultCannotOverwriteFindingsOrAdvanceProgress() {
        long task=task(List.of(a,b)); tx.executeWithoutResult(s->results.onResult(a,report(task,true,RptVirusResult.Status.COMPLETE)));
        long finding=finding(task); tx.executeWithoutResult(s->results.onResult(a,report(task,false,RptVirusResult.Status.COMPLETE)));
        assertEquals(finding,finding(task)); assertEquals(50,jdbc.queryForObject("SELECT progress FROM t_virus_scan_task WHERE id=?",Integer.class,task));
        tx.executeWithoutResult(s->results.onResult(b,report(task,false,RptVirusResult.Status.COMPLETE)));
        assertEquals(2,jdbc.queryForObject("SELECT status FROM t_virus_scan_task WHERE id=?",Integer.class,task));
    }
    @Test void outsiderAndUnknownTaskCannotCreateFindings() {
        long task=task(List.of(a)); tx.executeWithoutResult(s->results.onResult(b,report(task,true,RptVirusResult.Status.COMPLETE)));
        tx.executeWithoutResult(s->results.onResult(a,report(Long.MAX_VALUE,true,RptVirusResult.Status.COMPLETE)));
        assertEquals(0,jdbc.queryForObject("SELECT count(*) FROM t_virus_finding WHERE task_id=?",Integer.class,task));
        assertEquals(0,jdbc.queryForObject("SELECT progress FROM t_virus_scan_task WHERE id=?",Integer.class,task));
    }
    @Test void partialCoverageIsVisibleAndCannotClaimSuccessfulCompletion() {
        long task=task(List.of(a)); var partial=report(task,true,RptVirusResult.Status.PARTIAL);
        assertThrows(IllegalArgumentException.class,()->tx.executeWithoutResult(s->results.onResult(a,partial.toBuilder().setStatus(RptVirusResult.Status.COMPLETE).build())));
        tx.executeWithoutResult(s->results.onResult(a,partial)); assertEquals(3,jdbc.queryForObject("SELECT status FROM t_virus_scan_task WHERE id=?",Integer.class,task));
        var evidence=query.taskEvidence(task).get(0); assertEquals("partial",evidence.get("state")); assertTrue(JsonUtils.write(evidence).contains("unreadable")); assertFalse(JsonUtils.write(evidence).contains("report_b64"));
    }
    @Test void timedOutLateEvidenceIsRetainedWithoutReopeningTask() {
        long task=task(List.of(a)); jdbc.update("UPDATE t_virus_scan_task SET status=3 WHERE id=?",task); jdbc.update("UPDATE t_virus_task_agent SET state='timeout' WHERE task_id=?",task);
        tx.executeWithoutResult(s->results.onResult(a,report(task,true,RptVirusResult.Status.COMPLETE)));
        assertEquals(3,jdbc.queryForObject("SELECT status FROM t_virus_scan_task WHERE id=?",Integer.class,task)); assertEquals(1,((Number)query.taskEvidence(task).get(0).get("late")).intValue());
    }
    @Test void pendingActionDoesNotChangePhysicalStateAndFailurePreservesIt() {
        long task=task(List.of(a)); tx.executeWithoutResult(s->results.onResult(a,report(task,true,RptVirusResult.Status.COMPLETE))); long finding=finding(task); String command=command(finding,"quarantine");
        assertEquals(0,jdbc.queryForObject("SELECT status FROM t_virus_finding WHERE id=?",Integer.class,finding));
        assertThrows(IllegalArgumentException.class,()->command(finding,"delete")); receipt(command,Map.of(finding,false),TerminalState.FAILED);
        assertEquals(0,jdbc.queryForObject("SELECT status FROM t_virus_finding WHERE id=?",Integer.class,finding)); assertEquals("failed",query.actionHistory(finding).get(0).get("state"));
    }
    @Test void successfulReceiptBindsQuarantineObjectAndSupportsRestore() throws Exception {
        long task=task(List.of(a)); tx.executeWithoutResult(s->results.onResult(a,report(task,true,RptVirusResult.Status.COMPLETE))); long finding=finding(task); String command=command(finding,"quarantine");
        receipt(command,Map.of(finding,true),TerminalState.DONE); assertEquals(1,jdbc.queryForObject("SELECT status FROM t_virus_finding WHERE id=?",Integer.class,finding));
        String restore=command(finding,"restore"); assertEquals("c".repeat(32),commands.get(restore).getVirusAction().getTargets(0).getQuarantineId());
        receipt(restore,Map.of(finding,true),TerminalState.DONE); assertEquals(3,jdbc.queryForObject("SELECT status FROM t_virus_finding WHERE id=?",Integer.class,finding));
        capture("restored",task);
    }
    @Test void wrongTargetOrMissingReceiptCannotMarkActionSuccessful() {
        long task=task(List.of(a)); tx.executeWithoutResult(s->results.onResult(a,report(task,true,RptVirusResult.Status.COMPLETE))); long finding=finding(task); String command=command(finding,"delete");
        receipt(command,Map.of(finding+1,true),TerminalState.DONE); assertEquals(0,jdbc.queryForObject("SELECT status FROM t_virus_finding WHERE id=?",Integer.class,finding));
        assertEquals("failed",query.actionHistory(finding).get(0).get("state"));
    }
    @Test void timeoutAndRepeatedReceiptsDoNotInventConfirmedState() {
        long task=task(List.of(a)); tx.executeWithoutResult(s->results.onResult(a,report(task,true,RptVirusResult.Status.COMPLETE))); long finding=finding(task); String command=command(finding,"delete");
        receipt(command,Map.of(),TerminalState.TIMEOUT); receipt(command,Map.of(finding,true),TerminalState.DONE);
        assertEquals(0,jdbc.queryForObject("SELECT status FROM t_virus_finding WHERE id=?",Integer.class,finding)); assertEquals("timeout",query.actionHistory(finding).get(0).get("state"));
    }
    @Test void legacyAgentEmptyReleaseInvalidPathAndDisabledActorAreRefused() {
        jdbc.update("UPDATE t_agent SET virus_execution_contract=0 WHERE agent_id=?",a); assertThrows(IllegalArgumentException.class,()->task(List.of(a)));
        jdbc.update("UPDATE t_agent SET virus_execution_contract=2 WHERE agent_id=?",a);
        assertThrows(IllegalArgumentException.class,()->tx.execute(s->tasks.createTask("bad",List.of(a),3,List.of(" "),actor)));
        jdbc.update("UPDATE t_virus_db SET hash_count=0 WHERE id=?",release); assertThrows(IllegalArgumentException.class,()->task(List.of(a)));
        jdbc.update("UPDATE t_user SET status=0 WHERE id=?",actor); assertThrows(IllegalArgumentException.class,()->tx.executeWithoutResult(s->actions.updateRealtime(false,"alert_only",actor)));
    }
    @Test void whitelistIsIdempotentAndDoesNotEraseEvidenceOrPhysicalState() {
        long task=task(List.of(a)); tx.executeWithoutResult(s->results.onResult(a,report(task,true,RptVirusResult.Status.COMPLETE))); long finding=finding(task);
        tx.executeWithoutResult(s->actions.act(List.of(finding),"whitelist",actor)); tx.executeWithoutResult(s->actions.act(List.of(finding),"whitelist",actor));
        assertEquals(1,jdbc.queryForObject("SELECT count(*) FROM t_virus_whitelist WHERE created_by=?",Integer.class,actor)); assertEquals(0,jdbc.queryForObject("SELECT status FROM t_virus_finding WHERE id=?",Integer.class,finding));
        assertThrows(IllegalArgumentException.class,()->tx.executeWithoutResult(s->actions.addWhitelistEntry("path","relative",null,actor)));
        assertThrows(IllegalArgumentException.class,()->tx.executeWithoutResult(s->actions.addWhitelistEntry("path","/",null,actor)));
    }
    @Test void queuedCommandsRecheckVersionAndCurrentActor() {
        long task=task(List.of(a)); Command scan=commands.values().stream().filter(Command::hasVirusScan).findFirst().orElseThrow();
        jdbc.update("UPDATE t_virus_db SET db_version=? WHERE id=?","new-"+version.substring(4),release);
        assertThrows(IllegalArgumentException.class,()->tx.execute(s->lifecycle.prepareDelivery(a,scan)));
        jdbc.update("UPDATE t_virus_db SET db_version=? WHERE id=?",version,release);
        jdbc.update("UPDATE t_user SET status=0 WHERE id=?",actor);
        assertThrows(IllegalArgumentException.class,()->tx.execute(s->lifecycle.prepareDelivery(a,scan)));
    }
    @Test void concurrentDuplicatesRetainOneEvidenceAndExactHostProgress() throws Exception {
        long task=task(List.of(a,b)); var workers=Executors.newFixedThreadPool(2);
        try {
            List<Future<?>> futures=new ArrayList<>(); for(int i=0;i<6;i++) { String agent=i%2==0?a:b; futures.add(workers.submit(()->tx.executeWithoutResult(s->results.onResult(agent,report(task,true,RptVirusResult.Status.COMPLETE))))); }
            for(var f:futures) f.get(20,TimeUnit.SECONDS);
        } finally { workers.shutdownNow(); }
        assertEquals(2,jdbc.queryForObject("SELECT count(*) FROM t_virus_finding WHERE task_id=?",Integer.class,task)); assertEquals(100,jdbc.queryForObject("SELECT progress FROM t_virus_scan_task WHERE id=?",Integer.class,task));
    }
    @Test void expiredOfflineActionsAllowFreshReviewAndCannotReplay() {
        long task=task(List.of(a)); tx.executeWithoutResult(s->results.onResult(a,report(task,true,RptVirusResult.Status.COMPLETE)));long id=finding(task);String command=command(id,"quarantine");
        jdbc.update("UPDATE t_virus_action_evidence SET created_at=? WHERE command_id=?",java.time.Instant.now().minusSeconds(960).toString(),command);
        tx.executeWithoutResult(s->tasks.sweepTimeout());assertEquals("timeout",query.actionHistory(id).get(0).get("state"));
        assertThrows(IllegalArgumentException.class,()->tx.execute(s->lifecycle.prepareDelivery(a,commands.get(command))));
        String fresh=command(id,"quarantine");assertNotEquals(command,fresh);
    }
    @Test void realtimeDeduplicatesAndRetainsInitialActionAfterManualRestore() {
        String raw=JsonUtils.write(Map.ofEntries(Map.entry("execution_contract",2),Map.entry("source","realtime_guard"),Map.entry("path","/tmp/realtime.sh"),Map.entry("sha256","d".repeat(64)),Map.entry("name","Realtime.Harmless"),Map.entry("engine","hash"),Map.entry("size",12),Map.entry("action","quarantined"),Map.entry("quarantine_id","c".repeat(32))));
        var event=RptSecurityEvent.newBuilder().setType("virus").setSeverity(Severity.SEV_HIGH).setDetail(raw).build();
        tx.executeWithoutResult(s->results.onRealtime(a,event,"realtime-id")); tx.executeWithoutResult(s->results.onRealtime(a,event,"realtime-id"));
        assertEquals(1,jdbc.queryForObject("SELECT count(*) FROM t_virus_finding WHERE agent_id=?",Integer.class,a));
        long id=jdbc.queryForObject("SELECT id FROM t_virus_finding WHERE agent_id=?",Long.class,a);
        receipt(command(id,"restore"),Map.of(id,true),TerminalState.DONE);
        assertEquals(raw,jdbc.queryForObject("SELECT initial_evidence FROM t_virus_finding WHERE id=?",String.class,id));
        assertEquals("quarantined",((com.fasterxml.jackson.databind.JsonNode)query.actionHistory(id).get(1).get("evidence")).path("action").asText());
        tx.executeWithoutResult(s->results.onRealtime(a,event.toBuilder().setDetail("{\"source\":\"realtime_guard\"}").build(),"legacy"));
        assertEquals(1,jdbc.queryForObject("SELECT count(*) FROM t_virus_finding WHERE agent_id=?",Integer.class,a));
    }
    @Test void partialBatchReceiptsConfirmOnlyTheirSuccessfulTargets() {
        long task=task(List.of(a));
        var first=report(task,true,RptVirusResult.Status.COMPLETE);
        var two=first.toBuilder().setFilesScanned(2).setFilesSeen(2).addFindings(first.getFindings(0).toBuilder().setPath("/tmp/second.sh")).build();
        tx.executeWithoutResult(s->results.onResult(a,two));
        var ids=jdbc.queryForList("SELECT id FROM t_virus_finding WHERE task_id=? ORDER BY id",Long.class,task);
        var outcome=tx.execute(s->actions.act(ids,"quarantine",actor)); String command=((List<String>)outcome.get("commands")).get(0);
        receipt(command,Map.of(ids.get(0),true,ids.get(1),false),TerminalState.FAILED);
        assertEquals(1,jdbc.queryForObject("SELECT status FROM t_virus_finding WHERE id=?",Integer.class,ids.get(0)));
        assertEquals(0,jdbc.queryForObject("SELECT status FROM t_virus_finding WHERE id=?",Integer.class,ids.get(1)));
        assertEquals("succeeded",query.actionHistory(ids.get(0)).get(0).get("state")); assertEquals("failed",query.actionHistory(ids.get(1)).get(0).get("state"));
    }
    @Test void reportFailureRollsBackDedupAndAuthenticatedHostScopesReplay() {
        var props=new AlinkSecProperties(); props.getDatabase().setType("postgres".equals(System.getProperty("alinksec.integration.database"))?"postgres":"sqlite");
        var dispatcher=new com.alinksec.service.report.ReportDispatcher(mock(com.alinksec.service.heartbeat.HeartbeatService.class),mock(com.alinksec.service.asset.AssetService.class),mock(com.alinksec.service.alert.SecurityEventService.class),mock(CommandService.class),mock(com.alinksec.service.baseline.BaselineResultService.class),mock(com.alinksec.service.scan.ScanResultService.class),results,mock(com.alinksec.service.fix.FixResultService.class),mock(com.alinksec.service.metrics.MetricsForwarder.class),mock(com.alinksec.service.log.LogBatchService.class),jdbc,new DatabaseDialect(props),new DataSourceTransactionManager(pool),mock(com.alinksec.service.fix.WindowsUpdateService.class),mock(com.alinksec.service.evidence.EvidenceService.class));
        long task=task(List.of(a,b)); String id="rollback-"+UUID.randomUUID();
        var report=Report.newBuilder().setAgentId(b).setReportId(id).setVirusResult(report(task,true,RptVirusResult.Status.PARTIAL).toBuilder().setStatus(RptVirusResult.Status.COMPLETE)).build();
        assertThrows(IllegalArgumentException.class,()->dispatcher.dispatch(a,report));
        assertEquals(0,jdbc.queryForObject("SELECT count(*) FROM t_virus_finding WHERE task_id=?",Integer.class,task));
        var valid=report.toBuilder().setVirusResult(report(task,true,RptVirusResult.Status.COMPLETE)).build();
        dispatcher.dispatch(a,valid); dispatcher.dispatch(b,valid); dispatcher.dispatch(a,valid);
        assertEquals(2,jdbc.queryForObject("SELECT count(*) FROM t_virus_finding WHERE task_id=?",Integer.class,task));
        assertEquals(100,jdbc.queryForObject("SELECT progress FROM t_virus_scan_task WHERE id=?",Integer.class,task));
    }
    @Test void obsoletePolicyCannotReplayAndRollbackKeepsCurrentSnapshot() {
        var guard=new com.alinksec.service.protect.PolicyCommandGuard(jdbc);
        var row=jdbc.queryForMap("SELECT version,CAST(content AS TEXT) AS content FROM t_policy_state WHERE id=1");
        var old=Command.newBuilder().setPolicySync(CmdPolicySync.newBuilder().setPolicyVersion("v"+row.get("version")).setPolicyJson((String)row.get("content"))).build();
        tx.executeWithoutResult(s->{ actions.updateRealtime(false,"alert_only",actor); s.setRollbackOnly(); });
        assertEquals(old,tx.execute(s->guard.prepareDelivery(a,old)));
        tx.executeWithoutResult(s->actions.updateRealtime(false,"alert_only",actor));
        assertThrows(IllegalArgumentException.class,()->tx.execute(s->guard.prepareDelivery(a,old)));
    }
    @Test void capturedConsoleLifecycleUsesActualCommittedDatabaseResponses() throws Exception {
        jdbc.update("INSERT INTO t_virus_finding(agent_id,path,name,sha256,size,engine,severity,action_taken,status) VALUES(?,'/tmp/legacy.sh','Legacy.Allowlist',?,12,'hash',3,'whitelisted',4)",b,"e".repeat(64));
        long task=task(List.of(a,b)); tx.executeWithoutResult(s->results.onResult(a,report(task,true,RptVirusResult.Status.PARTIAL))); tx.executeWithoutResult(s->results.onResult(b,report(task,false,RptVirusResult.Status.COMPLETE)));
        long id=finding(task); Map<String,Object> stages=new LinkedHashMap<>(); stages.put("active",snapshot(task,id));
        String failed=command(id,"quarantine"); stages.put("pending",snapshot(task,id)); receipt(failed,Map.of(id,false),TerminalState.FAILED); stages.put("failed",snapshot(task,id));
        receipt(command(id,"quarantine"),Map.of(id,true),TerminalState.DONE); stages.put("quarantined",snapshot(task,id));
        receipt(command(id,"restore"),Map.of(id,true),TerminalState.DONE); stages.put("restored",snapshot(task,id));
        tx.executeWithoutResult(s->actions.act(List.of(id),"whitelist",actor)); tx.executeWithoutResult(s->actions.updateRealtime(false,"alert_only",actor)); stages.put("whitelisted",snapshot(task,id));
        String directory=System.getenv("ALINKSEC_DETECTION_FIXTURE_DIR"); if(directory!=null && !directory.isBlank()) {
            Path path=Path.of(directory); Files.createDirectories(path); Files.writeString(path.resolve("console-"+("postgres".equals(System.getProperty("alinksec.integration.database"))?"postgres":"sqlite")+".json"),JsonUtils.write(Map.of("stages",stages,"finding",id,"task",task,"agent",a)));
        }
    }
    Map<String,Object> snapshot(long task,long finding) {
        return Map.of("stats",query.stats(),"findings",query.findings(null,null,1,100),"tasks",query.tasks(1,100),"evidence",query.taskEvidence(task),"history",query.actionHistory(finding),"db",query.dbVersions(),"whitelist",query.whitelist());
    }
    void capture(String state,long task) throws Exception {
        String directory=System.getenv("ALINKSEC_DETECTION_FIXTURE_DIR"); if(directory==null || directory.isBlank()) return;
        Path path=Path.of(directory); Files.createDirectories(path);
        Files.writeString(path.resolve(state+".json"),JsonUtils.write(Map.of("stats",query.stats(),"findings",query.findings(null,null,1,100),"tasks",query.tasks(1,100),"evidence",query.taskEvidence(task),"history",query.actionHistory(finding(task)),"db",query.dbVersions(),"whitelist",query.whitelist())));
    }
}
