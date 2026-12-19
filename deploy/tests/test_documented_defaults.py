"""Compare operator-facing defaults with their Go, Java and YAML definitions."""

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
ARCHITECTURE = "docs/01-总体架构与技术选型.md"
PROTOCOL = "docs/02-通信协议设计.md"
AGENT_DESIGN = "docs/04-Agent设计与策略规范.md"
EXTENSIONS = "docs/05-扩展能力设计.md"
DEPLOYMENT = "docs/06-部署文档.md"
DATABASE = "docs/03-数据库设计.md"
DELIVERY = "docs/80-发版准备与现场交付.md"
LINUX_PROTECTION = "docs/11-登录与文件防护.md"
BASELINE = "docs/18-基线模板审核与系统适配.md"
REPORTS = "docs/73-报表增强与历史快照.md"
EVIDENCE = "docs/74-集中取证与自动恢复点.md"
WEBHOOK = "docs/110-Webhook业务回执校验、限流退避与失败可见性规范.md"
RETENTION = "docs/112-全平台数据保留生命周期、容量监控与安全归档清理规范.md"
ASSET_COLLECTION = "docs/95-资产采集时效与磁盘查询.md"
CLUSTER = "deploy/cluster/README.md"
DEPLOYMENT_CHECKLIST = "deploy/部署检查清单.md"
AGENT_CONFIG = "agent/internal/config/config.go"
AGENT_COMM = "agent/internal/comm/comm.go"
GATEWAY = "server/alinksec-gateway/src/main/java/com/alinksec/gateway/rest"
SERVICE = "server/alinksec-service/src/main/java/com/alinksec/service"
BOOTSTRAP = "server/alinksec-bootstrap/src/main"
APPLICATION = f"{BOOTSTRAP}/resources/application.yml"


class DocumentedDefaultsTest(unittest.TestCase):
    def source_number(self, path, pattern):
        matches = re.findall(pattern, (ROOT / path).read_text(encoding="utf-8"))
        self.assertEqual(1, len(matches), f"{path}: expected one definition for {pattern}")
        return int(matches[0])

    def assert_documented(self, path, passage):
        self.assertIn(passage, (ROOT / path).read_text(encoding="utf-8"), path)

    def test_offline_queue(self):
        queue = "agent/internal/comm/queue.go"
        limit = self.source_number(queue, r"\bmaxQueueBytes\s*=\s*(\d+)\s*<<\s*20\b")
        reserve = self.source_number(queue, r"\bdefaultCriticalReserveBytes\s*=\s*(\d+)\s*<<\s*20\b")
        hours = self.source_number(queue, r"\bmaxEntryAge\s*=\s*(\d+)\s*\*\s*time\.Hour\b")
        self.assert_documented(AGENT_DESIGN, f"队列上限 {limit} MiB，其中 {reserve} MiB 为关键报告预留。单条最长保留 {hours} 小时")
        self.assert_documented(ARCHITECTURE, f"队列上限 {limit} MiB、单条最长保留 {hours} 小时")
        self.assert_documented(DEPLOYMENT, f"上限 {limit} MiB，按优先级淘汰，单条最长保留 {hours} 小时")
        self.assert_documented("README.md", f"**{limit} MiB offline queue**<br/>Persistent reports · {hours}-hour retention limit")
        self.assert_documented("README.md", f"Persistent JSONL Queue<br/>{limit} MiB · up to {hours} hours")
        self.assert_documented("README-cn.md", f"**{limit} MiB 断网队列**<br/>报告落盘 · 最长保留 {hours} 小时")
        self.assert_documented("README-cn.md", f"JSONL 持久化队列<br/>{limit} MiB · 最长 {hours} 小时")

    def test_login_token_lifetime(self):
        hours = self.source_number(f"{GATEWAY}/AuthController.java", r"\bTOKEN_TTL_SECONDS\s*=\s*(\d+)\s*\*\s*3600\b")
        self.assert_documented(ARCHITECTURE, f"JWT 有效期 {hours} 小时")

    def test_enrollment_defaults(self):
        controller = f"{GATEWAY}/HostsController.java"
        uses = self.source_number(controller, r'@RequestParam\(defaultValue\s*=\s*"(\d+)"\)\s*int maxUses')
        days = self.source_number(controller, r'@RequestParam\(defaultValue\s*=\s*"(\d+)"\)\s*int validDays')
        self.assert_documented(ARCHITECTURE, f"普通注册码默认可使用 {uses} 次，有效期 {days} 天")

    def test_uninstall_token_lifetime_and_flag(self):
        minutes = self.source_number(AGENT_COMM, r"\bUninstallExpire\s*=\s*time\.Now\(\)\.Add\((\d+)\s*\*\s*time\.Minute\)")
        seconds = self.source_number(f"{GATEWAY}/HostsController.java", r'"validForSec",\s*(\d+)\s*,')
        self.assertEqual(minutes * 60, seconds, "Uninstall API and Agent report different lifetimes")
        self.assert_documented(AGENT_DESIGN, f"目标 Agent 布防后 {minutes} 分钟有效")
        self.assert_documented(DEPLOYMENT, f"布防后 {minutes} 分钟内")
        self.assert_documented("README.md", f"**{minutes}-minute uninstall token**")
        self.assert_documented("README-cn.md", f"**{minutes} 分钟卸载口令**")
        self.assert_documented(AGENT_DESIGN, "alinksec-agent uninstall --token <口令>")
        source = (ROOT / "agent/cmd/agent/main.go").read_text(encoding="utf-8")
        self.assertRegex(source, r'(?s)func cmdUninstall\([^}]+?fs\.String\("token",')

    def test_heartbeat_and_offline_scan(self):
        heartbeat = self.source_number(AGENT_CONFIG, r"\bc\.HeartbeatInterval\s*=\s*(\d+)\s*\*\s*time\.Second\b")
        service = f"{SERVICE}/heartbeat/HeartbeatService.java"
        threshold = self.source_number(service, r"\bOFFLINE_SECONDS\s*=\s*(\d+)\s*;")
        interval = self.source_number(service, r"fixedDelay\s*=\s*(\d+)_000,\s*initialDelay\s*=\s*\d+_000\)\s*public void markOfflineAgents")
        initial = self.source_number(service, r"initialDelay\s*=\s*(\d+)_000\)\s*public void markOfflineAgents")
        self.assert_documented(ARCHITECTURE, f"Agent 默认每 {heartbeat} 秒上报")
        self.assert_documented(ARCHITECTURE, f"服务端离线阈值为 {threshold} 秒；启动后首次扫描等待 {initial} 秒，每次扫描完成后间隔 {interval} 秒")
        self.assert_documented(PROTOCOL, f"心跳默认间隔 {heartbeat} 秒。服务端离线阈值 {threshold} 秒，每轮离线扫描完成后间隔 {interval} 秒")

    def test_asset_collection(self):
        hours = self.source_number(AGENT_CONFIG, r"\bc\.CollectInterval\s*=\s*(\d+)\s*\*\s*time\.Hour\b")
        seconds = self.source_number(AGENT_COMM, r"\binitialAt\s*:=\s*time\.Now\(\)\.Add\((\d+)\s*\*\s*time\.Second\)")
        self.assert_documented(
            AGENT_DESIGN, f"启动约 {seconds} 秒后首次尝试。`collect_interval` 默认 {hours} 小时"
        )

    def test_builtin_protection_defaults(self):
        policy = (ROOT / SERVICE / "protect/PolicyStoreService.java").read_text(encoding="utf-8")
        for rule_id in ("PR-0002", "PR-0003"):
            with self.subTest(rule=rule_id):
                self.assertRegex(
                    policy,
                    rf"VALUES \('{rule_id}',[^\n]+\n\s+'[^'\n]+',\n\s+'\[\"alert\"\]',\s*\d+,\s*true,\s*true\)",
                )
        self.assert_documented(LINUX_PROTECTION, "默认启用，仅告警")
        self.assert_documented(PROTOCOL, "Linux 文件完整性和 SSH 内置规则默认仅告警")

        migration = ROOT / "deploy/migrations/V015__detection_execution_evidence.sql"
        sql = migration.read_text(encoding="utf-8")
        self.assertRegex(sql, r"realtime_enabled\s+INTEGER\s+NOT NULL\s+DEFAULT\s+1\b")
        self.assertRegex(sql, r"realtime_action\s+VARCHAR\(\d+\)\s+NOT NULL\s+DEFAULT\s+'quarantine'")
        self.assert_documented(EXTENSIONS, "平台实时防护默认启用，动作默认为「检出后隔离」")

    def test_command_retries(self):
        repository = f"{SERVICE}/command/CommandRepository.java"
        timeout = self.source_number(repository, r"\bACK_TIMEOUT_SECONDS\s*=\s*(\d+)\s*;")
        retries = self.source_number(repository, r"\bMAX_RETRY\s*=\s*(\d+)\s*;")
        interval = self.source_number(
            f"{SERVICE}/command/CommandService.java",
            r"fixedDelay\s*=\s*(\d+)_000,\s*initialDelay\s*=\s*\d+_000\)\s*public void sweepTimeout",
        )
        self.assert_documented(PROTOCOL, f"每轮完成后等待 {interval} 秒扫描")
        self.assert_documented(PROTOCOL, f"ACK 超过 {timeout} 秒未到时尝试重推。最多重推 {retries} 次")

    def test_command_batches(self):
        size = self.source_number(APPLICATION, r"\$\{ALINKSEC_CMD_BATCH_SIZE:(\d+)\}")
        interval = self.source_number(APPLICATION, r"\$\{ALINKSEC_CMD_BATCH_INTERVAL_MS:(\d+)\}")
        self.assert_documented(PROTOCOL, f"默认每波 {size} 台，波次间隔 {interval / 1000:g} 秒")

    def test_database_migration_index(self):
        migrations = sorted((ROOT / "deploy/migrations").glob("V*.sql"))
        self.assertTrue(migrations, "Expected PostgreSQL migration files")
        version = migrations[-1].name.split("__", 1)[0]
        for path in (DATABASE, DEPLOYMENT, CLUSTER, DELIVERY):
            with self.subTest(document=path):
                self.assert_documented(path, f"当前主线迁移截至 `{version}`")
        self.assert_documented(DATABASE, f"PostgreSQL 初始 SQL 和 V001～{version} 中")

        source_tables = {}
        for path in [ROOT / "deploy/sql/001_init.sql", *migrations]:
            for name in re.findall(
                r"^[ \t]*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(t_\w+)\s*\(",
                path.read_text(encoding="utf-8"),
                re.IGNORECASE | re.MULTILINE,
            ):
                source_tables.setdefault(name, path.relative_to(ROOT).as_posix())
        doc = (ROOT / DATABASE).read_text(encoding="utf-8")
        entries = re.findall(r"^\| `(t_\w+)` \| \[[^]]+\]\(\.\./([^)]+)\)", doc, re.MULTILINE)
        self.assertEqual(len(entries), len(dict(entries)), "Duplicate table in the database index")
        self.assertDictEqual(source_tables, dict(entries))

    def test_sqlite_migration_registration(self):
        source = ROOT / BOOTSTRAP / "java/com/alinksec/bootstrap/SqliteDatabaseConfiguration.java"
        registry = re.search(r"\bMIGRATIONS\s*=\s*List\.of\(([^)]*)\)", source.read_text(encoding="utf-8"))
        self.assertIsNotNone(registry, "Expected SQLite startup migration registry")
        sqlite_migrations = re.findall(r'"(db/(?:common|sqlite)/V\d+__\w+\.sql)"', registry.group(1))
        for migration in sqlite_migrations:
            with self.subTest(migration=migration):
                self.assertTrue((ROOT / BOOTSTRAP / "resources" / migration).is_file())
        postgres_migrations = sorted((ROOT / "deploy/migrations").glob("V*.sql"))
        self.assertEqual(
            [path.name.split("__", 1)[0] for path in postgres_migrations],
            [Path(path).name.split("__", 1)[0] for path in sqlite_migrations],
            "SQLite startup and PostgreSQL deployment must cover the same migration versions in order",
        )

    def test_asset_software_pagination(self):
        controller = f"{GATEWAY}/HostsController.java"
        size = self.source_number(controller, r'@RequestParam\(defaultValue = "(\d+)"\) int size\) \{\s*int safePage')
        maximum = self.source_number(controller, r"int safeSize = Math\.max\(1, Math\.min\(size, (\d+)\)\);")
        self.assert_documented(ASSET_COLLECTION, f"默认每页 {size} 条，最多 {maximum} 条")

    def test_cluster_dispatch_and_ingress_defaults(self):
        interval = self.source_number(APPLICATION, r"\$\{ALINKSEC_CMD_POLL_MS:(\d+)\}")
        config = f"{SERVICE}/cluster/ClusterProperties.java"
        report_mib = self.source_number(config, r"\bmaxReportBytes\s*=\s*(\d+)\s*<<\s*20;")
        pending = self.source_number(config, r"\bmaxPendingReports\s*=\s*([\d_]+);")
        pending_mib = self.source_number(config, r"\bmaxPendingBytes\s*=\s*(\d+)L\s*<<\s*20;")
        history = self.source_number(config, r"\bmaxHistoryReports\s*=\s*([\d_]+);")
        self.assert_documented(CLUSTER, f"上一轮结束后等待 {interval} 毫秒")
        self.assert_documented(CLUSTER, f"每报告 {report_mib} MiB、待处理 {pending:,} 条／{pending_mib} MiB、历史 {history:,} 条")

    def test_baseline_task_limits(self):
        service = f"{SERVICE}/baseline/BaselineTaskService.java"
        hosts = self.source_number(service, r"\bagentIds\.size\(\)\s*>\s*(\d+)")
        checks = self.source_number(service, r'\.get\("itemCount"\)\)\.intValue\(\)\s*>\s*(\d+)')
        self.assert_documented(BASELINE, f"普通核查每次最多选择 {hosts} 台主机")
        self.assert_documented(BASELINE, f"每台主机单次最多下发 {checks} 项检查")

    def test_report_and_evidence_retention_defaults(self):
        report_days = self.source_number(APPLICATION, r"\$\{ALINKSEC_RETENTION_REPORT_DAYS:(\d+)\}")
        snapshots = self.source_number(APPLICATION, r"\$\{ALINKSEC_RETENTION_REPORT_MAX_SNAPSHOTS:(\d+)\}")
        self.assert_documented(REPORTS, f"默认保留 {report_days} 天，全平台默认最多 {snapshots} 份")

        evidence_days = self.source_number(APPLICATION, r"\$\{ALINKSEC_RETENTION_EVIDENCE_DAYS:(\d+)\}")
        requests = self.source_number(APPLICATION, r"\$\{ALINKSEC_RETENTION_EVIDENCE_MAX_REQUESTS:(\d+)\}")
        bytes_limit = self.source_number(APPLICATION, r"\$\{ALINKSEC_RETENTION_EVIDENCE_MAX_BYTES:(\d+)\}")
        self.assert_documented(
            EVIDENCE,
            f"全平台默认最多 {requests} 条请求及 {bytes_limit / (1 << 20):g} MiB 文件字节，默认保留 {evidence_days} 天",
        )

    def test_backup_schedule_defaults(self):
        script = "deploy/backup_schedule.py"
        minutes = self.source_number(script, r"configure\.add_argument\('--interval-minutes', type=int, default=(\d+)\)")
        keep = self.source_number(script, r"configure\.add_argument\('--keep', type=int, default=(\d+)\)")
        self.assert_documented(EVIDENCE, f"默认每 {minutes} 分钟备份一次，保留 {keep} 个自动检查点")

    def test_webhook_delivery_limits(self):
        page_size = self.source_number(
            f"{GATEWAY}/NotifyDeliveryController.java", r'@RequestParam\(defaultValue = "(\d+)"\) int size'
        )
        service = f"{SERVICE}/notify/NotifyService.java"
        page_max = self.source_number(service, r"\bint safeSize = Math\.max\(1, Math\.min\(size, (\d+)\)\);")
        attempts = self.source_number(service, r"\bMAX_ATTEMPTS\s*=\s*(\d+);")
        self.assert_documented(WEBHOOK, f"默认每页 {page_size} 条，最多 {page_max} 条")
        self.assert_documented(WEBHOOK, f"第 {attempts} 次失败标记为 `exhausted`")

    def test_compose_image_examples(self):
        for suffix in ("", ".lite"):
            directory = ROOT / "deploy/docker"
            compose = (directory / f"docker-compose{suffix}.yml").read_text(encoding="utf-8")
            example = (directory / f".env{suffix}.example").read_text(encoding="utf-8")
            defaults = re.findall(r"image:\s*\$\{(ALINKSEC_\w+_IMAGE):-([^}]+)\}", compose)
            overrides = re.findall(r"^#\s*(ALINKSEC_\w+_IMAGE)=(\S+)$", example, re.MULTILINE)
            with self.subTest(compose=suffix or "standard"):
                self.assertTrue(defaults, "Expected published image defaults")
                self.assertDictEqual(dict(defaults), dict(overrides))

    def test_checklist_agent_version(self):
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        self.assert_documented(DEPLOYMENT_CHECKLIST, f"`version` 输出为 `alinksec-agent {version}`")

    def test_retention_schedule_and_archive_defaults(self):
        application = (ROOT / APPLICATION).read_text(encoding="utf-8")
        defaults = dict(re.findall(r"\$\{(ALINKSEC_RETENTION_\w+):([^}]+)\}", application))
        for key in ("ENABLED", "POLL_MS", "ARCHIVE_DIR", "BATCH_DELETE_SIZE"):
            variable = f"ALINKSEC_RETENTION_{key}"
            with self.subTest(variable=variable):
                self.assert_documented(RETENTION, f"| `{variable}` | `{defaults[variable]}` |")
        initial_seconds = self.source_number(
            f"{SERVICE}/ops/DataRetentionService.java",
            r"initialDelay\s*=\s*(\d+)_000L\)\s*public void scheduledRun",
        )
        hours = int(defaults["ALINKSEC_RETENTION_POLL_MS"]) / 3_600_000
        self.assert_documented(RETENTION, f"首次等待 {initial_seconds} 秒，默认在上一轮完成后等待 {hours:g} 小时")

    def test_ci_release_gate_and_fast_ci_contracts(self):
        ci_fast = (ROOT / ".github/workflows/ci-fast.yml").read_text(encoding="utf-8")
        self.assertIn("deploy/tests/sbom-audit.test.mjs", ci_fast)
        self.assertIn("go vet ./...", ci_fast)
        ci_full = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        ci_gate = (ROOT / "deploy/release/ci-gate.mjs").read_text(encoding="utf-8")
        self.assertIn("deploy/release/sbom-audit.mjs", ci_full)
        self.assertIn("review-acceptance-browser.mjs", ci_full)
        for job in ("schema", "reporting", "source-trust", "vendor-advisories", "opencti-native", "scap-resolver", "baseline-upstream"):
            self.assertIn(f"'{job}'", ci_gate)
            self.assertIn(f"  {job}:", ci_full)

    def test_ops_health_domains_and_latency_telemetry_defaults(self):
        health_src = (ROOT / SERVICE / "ops/PlatformHealthService.java").read_text(encoding="utf-8")
        smoke_src = (ROOT / "deploy/tests/health-watchdog-smoke.py").read_text(encoding="utf-8")
        expected_domains = ("database", "disk", "queue", "audit", "engines", "certificates", "backup", "retention")
        for domain in expected_domains:
            self.assertIn(f'checks.put("{domain}"', health_src)
            self.assertIn(f"'{domain}'", smoke_src)
        latency_src = (ROOT / SERVICE / "ops/LatencyTelemetryService.java").read_text(encoding="utf-8")
        window = self.source_number(f"{SERVICE}/ops/LatencyTelemetryService.java", r"\bWINDOW_CAPACITY\s*=\s*(\d+)\s*;")
        self.assertEqual(256, window)
        self.assertIn("command_dispatch_to_ack", latency_src)
        self.assertIn("alert_event_to_ingest", latency_src)
        self.assertIn("decoy_local_response", latency_src)


if __name__ == "__main__":
    unittest.main()
