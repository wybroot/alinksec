#!/usr/bin/env bash
set -Eeuo pipefail

if [[ "${ALINKSEC_MIGRATION_TEST_ALLOW_FIXTURES:-}" != "true" ]]; then
  echo "Set ALINKSEC_MIGRATION_TEST_ALLOW_FIXTURES=true for a disposable PostgreSQL instance." >&2
  exit 1
fi
: "${PGHOST:?PGHOST is required}"
: "${PGDATABASE:?PGDATABASE is required}"
: "${PGUSER:?PGUSER is required}"
: "${PGPASSWORD:?PGPASSWORD is required}"
for command in psql pg_dump pg_restore mktemp; do
  command -v "$command" >/dev/null || { echo "Missing command: $command" >&2; exit 1; }
done

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work_dir="$(mktemp -d "${TMPDIR:-/tmp}/alinksec-pg-migrations.XXXXXX")"
suffix="${BASHPID}_${RANDOM}"
test_database="alinksec_migration_test_${suffix}"
restore_database="alinksec_migration_restore_${suffix}"
app_role="alinksec_migration_app_${suffix}"
app_password="disposable-migration-app-password"
test_database_created=false
restore_database_created=false
cleanup_app_role=false
checks=0

owner_sql() { psql -X -q -v ON_ERROR_STOP=1 "$@"; }
test_sql() { PGDATABASE="$test_database" owner_sql "$@"; }
query() { test_sql -At -c "$1"; }

cleanup() {
  local status=$?
  trap - EXIT
  set +e
  if $restore_database_created; then
    owner_sql --set=test_db="$restore_database" <<'SQL' || status=1
SELECT format('DROP DATABASE %I WITH (FORCE)', :'test_db') \gexec
SQL
  fi
  if $test_database_created; then
    owner_sql --set=test_db="$test_database" <<'SQL' || status=1
SELECT format('DROP DATABASE %I WITH (FORCE)', :'test_db') \gexec
SQL
  fi
  if $cleanup_app_role; then
    owner_sql --set=app_role="$app_role" <<'SQL' || status=1
SELECT format('DROP ROLE IF EXISTS %I', :'app_role') \gexec
SQL
  fi
  if ((status == 0)); then
    rm -rf "$work_dir"
  else
    echo "Migration validation failed; temporary logs and backup: $work_dir" >&2
    if [[ -f "$work_dir/migration.log" ]]; then
      sed -n '1,100p' "$work_dir/migration.log" >&2
    fi
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { ((checks += 1)); printf 'ok %s - %s\n' "$checks" "$1"; }
assert_query() {
  local actual
  actual="$(query "$1")"
  [[ "$actual" == "$2" ]] || fail "Expected '$2', got '$actual' for: $1"
}
run_migrations() {
  env PGDATABASE="${2:-$test_database}" ALINKSEC_APP_DB_USER="$app_role" \
    ALINKSEC_APP_DB_PASSWORD="$app_password" ALINKSEC_BIND_ADDRESS=127.0.0.1 \
    ALINKSEC_MIGRATIONS_DIR="$1" bash "$repo_root/deploy/migrations/run-migrations.sh" \
    >"$work_dir/migration.log" 2>&1
}
expect_migration_failure() {
  if run_migrations "$1"; then
    fail "Migration unexpectedly succeeded: $2"
  fi
  [[ "$(<"$work_dir/migration.log")" == *"$2"* ]] || fail "Missing expected failure: $2"
}
app_sql() {
  PGDATABASE="$test_database" PGUSER="$app_role" PGPASSWORD="$app_password" \
    owner_sql "$@"
}

existing_role="$(owner_sql -At --set=app_role="$app_role" <<'SQL'
SELECT count(*) FROM pg_roles WHERE rolname = :'app_role';
SQL
)"
[[ "$existing_role" == "0" ]] || fail "Reserved test role already exists: $app_role"
owner_sql --set=test_db="$test_database" <<'SQL'
SELECT format('CREATE DATABASE %I', :'test_db') \gexec
SQL
test_database_created=true
cleanup_app_role=true
mkdir -p "$work_dir"/{empty,base,broken,tampered,renamed,crlf}
cp "$repo_root"/deploy/migrations/V*.sql "$work_dir/base/"

expect_migration_failure "$work_dir/missing" "Migration directory does not exist"
assert_query "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public'" "0"
assert_query "SELECT count(*) FROM pg_roles WHERE rolname = '$app_role'" "0"
pass "missing migration directory fails before database or role changes"

expect_migration_failure "$work_dir/empty" "No migration files found"
assert_query "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public'" "0"
assert_query "SELECT count(*) FROM pg_roles WHERE rolname = '$app_role'" "0"
pass "empty migration directory fails before database or role changes"

if test_sql --single-transaction -f "$repo_root/deploy/sql/001_init.sql" \
    -f "$repo_root/deploy/tests/fixtures/postgres/V002__broken.sql" >"$work_dir/invalid-schema.log" 2>&1; then
  fail "Schema import accepted invalid SQL"
fi
assert_query "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public'" "0"
pass "invalid bootstrap SQL returns failure and rolls back the schema"

test_sql -f "$repo_root/deploy/sql/001_init.sql" >"$work_dir/bootstrap.log" 2>&1
assert_query "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public'" "38"
assert_query "SELECT count(*) FROM t_role" "3"
pass "fresh schema imports 38 tables and seeded roles"

# Remove features added before versioned migrations to exercise the upgrade path.
test_sql <<'SQL'
DROP TABLE t_asset_process, t_asset_container, t_alert_notify_delivery;
ALTER TABLE t_agent DROP COLUMN isolation_status;
ALTER TABLE t_agent DROP COLUMN isolation_command_id;
ALTER TABLE t_agent DROP COLUMN isolation_error;
ALTER TABLE t_agent DROP COLUMN isolation_updated_at;
DELETE FROM t_protect_rule WHERE rule_id = 'PR-0001';
UPDATE t_policy_state SET content = '{"legacy":true}'::jsonb WHERE id = 1;
INSERT INTO t_agent (agent_id, hostname, os_type, machine_id)
VALUES ('migration-fixture-agent', 'legacy-host', 1, 'migration-fixture-machine');
INSERT INTO t_asset_software (agent_id, name, version)
VALUES ('migration-fixture-agent', 'legacy-software', '1.0');
INSERT INTO t_vuln_finding(task_id,agent_id,cve_id,software,installed_version,severity,status)
VALUES (0,'migration-fixture-agent','CVE-migration-fixture','legacy-software','1.0',3,2);
INSERT INTO t_patch_package(os_type,pkg_name,target_version,repo_type,filename,sha256,size) VALUES (1,'migration-patch','2.0','deb','legacy.deb',repeat('a',64),3);
INSERT INTO t_audit_log (method, path, body_digest, status, cost_ms)
VALUES ('POST', '/api/notify/channels', 'legacy-webhook-secret', 200, 1);
INSERT INTO t_baseline_task(task_no,name,scope,template_ids,status)
VALUES ('migration-baseline-evidence','Historical baseline','{}','{1}',2);
INSERT INTO t_baseline_result(task_id,agent_id,item_id,passed,actual,message)
SELECT id,'migration-fixture-agent',1,false,'historical value','historical reason'
FROM t_baseline_task WHERE task_no='migration-baseline-evidence';
INSERT INTO t_baseline_summary(task_id,agent_id,total,passed_count,failed_count,score)
SELECT id,'migration-fixture-agent',1,0,1,0 FROM t_baseline_task WHERE task_no='migration-baseline-evidence';
SQL
PGDATABASE="$test_database" pg_dump --format=custom --file="$work_dir/legacy.dump"
mkdir "$work_dir/pre-observation"
cp "$work_dir/base/"*.sql "$work_dir/pre-observation/"
rm "$work_dir/pre-observation/V038__asset_observation_history.sql"
rm "$work_dir/pre-observation/V039__protection_status_coverage.sql"
rm "$work_dir/pre-observation/V040__audit_enrichment_and_reliability.sql"
rm "$work_dir/pre-observation/V041__process_instance_binding.sql"
rm "$work_dir/pre-observation/V042__agent_identity_lifecycle.sql"
rm "$work_dir/pre-observation/V043__webhook_receipt_visibility.sql"
rm "$work_dir/pre-observation/V044__command_dispatch_scheduler.sql"
rm "$work_dir/pre-observation/V045__data_retention_lifecycle.sql"
rm "$work_dir/pre-observation/V046__agent_install_ticket.sql"
rm "$work_dir/pre-observation/V047__enrollment_host_group.sql"
rm "$work_dir/pre-observation/V048__host_samples.sql"
rm "$work_dir/pre-observation/V049__host_profile.sql"
rm "$work_dir/pre-observation/V050__upgrade_package_platform.sql"
run_migrations "$work_dir/pre-observation"
test_sql <<'SQL'
INSERT INTO t_asset_collection_state(agent_id,category,sequence,status,error,collected_at)
VALUES ('migration-fixture-agent','disks',7,'failed','permission_denied',9000);
INSERT INTO t_asset_disk(agent_id,mount,fs_type,total_bytes,used_bytes)
VALUES ('migration-fixture-agent','/retained','ext4',1000,400);
SQL
run_migrations "$work_dir/base"
assert_query "SELECT status || '|' || sequence || '|' || collected_at || '|' || received_at || '|' || succeeded_sequence || '|' || succeeded_collected_at || '|' || succeeded_received_at FROM t_asset_collection_state WHERE agent_id='migration-fixture-agent' AND category='disks'" "failed|7|9000|0|0|0|0"
assert_query "SELECT mount || '|' || used_bytes FROM t_asset_disk WHERE agent_id='migration-fixture-agent'" "/retained|400"
pass "asset observation migration preserves existing failure and rows without inventing successful history"
assert_query "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE'" "112"
assert_query "SELECT count(*) FROM t_schema_migration" "50"
assert_query "SELECT hostname || '|' || isolation_status FROM t_agent WHERE agent_id = 'migration-fixture-agent'" "legacy-host|0"
assert_query "SELECT name || '|' || version FROM t_asset_software WHERE agent_id = 'migration-fixture-agent'" "legacy-software|1.0"
assert_query "SELECT software_collection_status || '|' || distro_id || '|' || distro_version FROM t_agent WHERE agent_id='migration-fixture-agent'" "legacy||"
assert_query "SELECT package_repair_contract FROM t_agent WHERE agent_id='migration-fixture-agent'" "0"
assert_query "SELECT hardware_sequence + resources_at FROM t_agent WHERE agent_id='migration-fixture-agent'" "0"
assert_query "SELECT filename || '|' || sha256 || '|' || metadata_status || '|' || source || '|' || distro_id || '|' || architecture FROM t_patch_package WHERE pkg_name='migration-patch'" "legacy.deb|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|legacy|||"
assert_query "SELECT architecture FROM t_asset_software WHERE agent_id='migration-fixture-agent'" ""
assert_query "SELECT identity_status || '|' || source || '|' || architecture || '|' || distro_id || '|' || distro_version FROM t_vuln_finding WHERE agent_id='migration-fixture-agent'" "legacy||||"
assert_query "SELECT status || '|' || installed_version FROM t_vuln_finding WHERE agent_id='migration-fixture-agent'" "2|1.0"
assert_query "SELECT evidence_status || '|' || rule_source_id || '|' || rule_digest || '|' || rule_evidence FROM t_vuln_finding WHERE agent_id='migration-fixture-agent'" 'legacy|||{}'
assert_query "SELECT count(*) FROM t_cve_db WHERE rule_source_id<>'' OR rule_digest<>'' OR provenance<>'{}'" "0"
assert_query "SELECT count(*) FROM t_audit_log WHERE body_digest IS NOT NULL" "0"
assert_query "SELECT count(*) FROM t_protect_rule WHERE rule_id = 'PR-0001'" "1"
assert_query "SELECT content::text FROM t_policy_state WHERE id = 1" "{}"
pass "legacy upgrade restores missing features, preserves assets and scrubs old audit secrets"

assert_query "SELECT execution_status || '|' || actual || '|' || message || '|' || duration_ms FROM t_baseline_result WHERE agent_id='migration-fixture-agent'" "legacy|historical value|historical reason|0"
assert_query "SELECT legacy_count || '|' || error_count FROM t_baseline_summary WHERE agent_id='migration-fixture-agent'" "1|0"
assert_query "SELECT fix_current FROM v_baseline_result_definition WHERE id=1" "f"
app_sql -c "SELECT execution_status FROM t_baseline_result; SELECT fix_current FROM v_baseline_result_definition;" >"$work_dir/baseline-evidence.log"
pass "historical baseline evidence remains readable to the application without invented outcomes or automatic repair"

assert_query "SELECT name || '|' || enabled FROM t_baseline_template WHERE code='DJBH2.0-LINUX'" "Linux 旧参考模板（已停用）|false"
assert_query "SELECT count(*) FROM t_baseline_item WHERE template_id=1 AND NOT enabled AND fix_spec IS NULL" "60"
assert_query "SELECT name FROM t_baseline_item WHERE template_id=1 AND code='BL-LINUX-0050'" "恶意代码特征库有效性"
assert_query "SELECT count(*) FROM t_baseline_task_item WHERE task_id=1 AND name=(SELECT name FROM t_baseline_item WHERE id=1)" "0"
assert_query "SELECT count(*) FROM t_baseline_item WHERE template_id=1 AND code IN ('BL-LINUX-0030','BL-LINUX-0033','BL-LINUX-0047') AND CAST(\"check\" AS TEXT) LIKE '%||%'" "0"
app_sql -c "SELECT name FROM t_baseline_template; SELECT remediation FROM t_baseline_item;" >"$work_dir/baseline-retirement.log"
pass "legacy references retire without changing historical task definitions or enabling unsafe repairs"

test_sql -c "INSERT INTO t_audit_log (method, path, body_digest, status, cost_ms) VALUES ('POST', '/api/hosts/collect', 'new-safe-digest', 200, 1);"
applied_at="$(query "SELECT applied_at FROM t_schema_migration ORDER BY version")"
run_migrations "$work_dir/base"
assert_query "SELECT count(*) FROM t_schema_migration" "50"
assert_query "SELECT applied_at FROM t_schema_migration ORDER BY version" "$applied_at"
assert_query "SELECT count(*) FROM t_audit_log WHERE body_digest = 'new-safe-digest'" "1"
pass "repeat migrations preserve history and new audit records"

assert_query "SELECT NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolinherit OR rolreplication OR rolbypassrls) FROM pg_roles WHERE rolname = '$app_role'" "t"
app_sql <<'SQL'
INSERT INTO t_host_group (name) VALUES ('migration-app-group');
INSERT INTO t_agent (agent_id, hostname, os_type, group_id)
SELECT 'migration-app-agent', 'app-host', 1, id FROM t_host_group WHERE name = 'migration-app-group';
UPDATE t_agent SET hostname = 'updated-app-host' WHERE agent_id = 'migration-app-agent';
DELETE FROM t_agent WHERE agent_id = 'migration-app-agent';
DELETE FROM t_host_group WHERE name = 'migration-app-group';
INSERT INTO t_security_feed_schedule(source_id,enabled,interval_ms,updated_at)
VALUES ('migration-feed',1,300000,'2026-10-03T00:00:00Z');
INSERT INTO t_security_feed_state(source_id,kind,status) VALUES ('migration-feed','misp','failed');
UPDATE t_security_feed_state SET failure_count=CASE WHEN failure_count<1000 THEN failure_count+1 ELSE 1000 END
WHERE source_id='migration-feed';
INSERT INTO t_security_feed_run(id,source_id,trigger_type,started_at,status)
VALUES ('migration-run','migration-feed','scheduled','2026-10-03T00:00:00Z','failed');
DELETE FROM t_security_feed_run WHERE source_id='migration-feed' AND id NOT IN
  (SELECT id FROM t_security_feed_run WHERE source_id='migration-feed' ORDER BY started_at DESC,id DESC LIMIT 50);
SQL
assert_query "SELECT enabled || '|' || interval_ms FROM t_security_feed_schedule WHERE source_id='migration-feed'" "1|300000"
assert_query "SELECT failure_count FROM t_security_feed_state WHERE source_id='migration-feed'" "1"
assert_query "SELECT count(*) FROM t_security_feed_run WHERE source_id='migration-feed'" "1"
if app_sql -c 'CREATE TABLE privilege_escape(id INTEGER)' >"$work_dir/denied-ddl.log" 2>&1; then
  fail "Application role can create tables"
fi
if app_sql -c 'SELECT * FROM t_schema_migration' >"$work_dir/denied-history.log" 2>&1; then
  fail "Application role can read migration history"
fi
pass "application role supports DML and sequences but denies DDL and migration history"

app_sql -c "INSERT INTO t_baseline_template(code,name,os_type) VALUES ('migration-template-probe','Sequence probe',1);"
assert_query "SELECT id FROM t_baseline_template WHERE code='migration-template-probe'" "2"
app_sql -c "DELETE FROM t_baseline_template WHERE code='migration-template-probe';"
test_sql -c "SELECT nextval('t_baseline_template_id_seq') FROM generate_series(1,3);"
run_migrations "$work_dir/base"
assert_query "SELECT last_value FROM t_baseline_template_id_seq" "5"
app_sql -c "INSERT INTO t_baseline_template(code,name,os_type) VALUES ('migration-template-probe','Sequence probe',1);"
assert_query "SELECT id FROM t_baseline_template WHERE code='migration-template-probe'" "6"
app_sql -c "DELETE FROM t_baseline_template WHERE code='migration-template-probe';"
pass "reviewed template IDs advance past bootstrap seeds without reusing allocated IDs"

cp "$work_dir/base/"*.sql "$work_dir/broken/"
cp "$repo_root/deploy/tests/fixtures/postgres/V002__broken.sql" "$work_dir/broken/V999__broken.sql"
expect_migration_failure "$work_dir/broken" "migration_test_missing_function"
assert_query "SELECT count(*) FROM t_schema_migration" "50"
assert_query "SELECT to_regclass('public.t_migration_rollback_probe') IS NULL" "t"
assert_query "SELECT hostname FROM t_agent WHERE agent_id = 'migration-fixture-agent'" "legacy-host"
pass "failed migration rolls back schema, data and version history together"

cp "$work_dir/base/"*.sql "$work_dir/tampered/"
printf '\n-- changed after release\n' >>"$work_dir/tampered/V001__pre_release_upgrade.sql"
expect_migration_failure "$work_dir/tampered" "Migration checksum mismatch"
assert_query "SELECT count(*) FROM t_schema_migration" "50"
assert_query "SELECT count(*) FROM t_audit_log WHERE body_digest = 'new-safe-digest'" "1"
pass "changed released migration blocks execution"

cp "$work_dir/base/V001__pre_release_upgrade.sql" "$work_dir/renamed/V002__renamed_upgrade.sql"
expect_migration_failure "$work_dir/renamed" "Applied migration file is missing"
assert_query "SELECT count(*) FROM t_schema_migration" "50"
assert_query "SELECT count(*) FROM t_audit_log WHERE body_digest = 'new-safe-digest'" "1"
pass "missing or renamed applied migration blocks execution before pending changes"

for migration in "$work_dir/base/"*.sql; do
  sed 's/$/\r/' "$migration" >"$work_dir/crlf/$(basename "$migration")"
done
run_migrations "$work_dir/crlf"
assert_query "SELECT applied_at FROM t_schema_migration ORDER BY version" "$applied_at"
assert_query "SELECT count(*) FROM t_audit_log WHERE body_digest = 'new-safe-digest'" "1"
pass "CRLF and LF copies share the same migration checksum"

owner_sql --set=test_db="$restore_database" <<'SQL'
SELECT format('CREATE DATABASE %I', :'test_db') \gexec
SQL
restore_database_created=true
PGDATABASE="$restore_database" pg_restore --exit-on-error --no-owner --no-privileges \
  --dbname="$restore_database" "$work_dir/legacy.dump"
restored_state="$(PGDATABASE="$restore_database" owner_sql -At -c "
  SELECT hostname || '|' || (SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public')
  FROM t_agent WHERE agent_id = 'migration-fixture-agent';")"
[[ "$restored_state" == "legacy-host|35" ]] || fail "Unexpected restored legacy state: $restored_state"
pass "legacy backup restores into a fresh database with original schema and host data"

run_migrations "$work_dir/base" "$restore_database"
restored_state="$(PGDATABASE="$restore_database" owner_sql -At -c "
  SELECT isolation_status || '|' || (SELECT count(*) FROM t_schema_migration)
  FROM t_agent WHERE agent_id = 'migration-fixture-agent';")"
[[ "$restored_state" == "0|50" ]] || fail "Unexpected restored upgrade state: $restored_state"
pass "restored backup can upgrade through the production migration runner"
printf 'Passed %s PostgreSQL migration checks.\n' "$checks"
