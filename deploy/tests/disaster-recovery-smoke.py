#!/usr/bin/env python3
"""Real Docker Compose cold-restore and new-host DR smoke drills; CI runner only."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

assert os.environ.get('ALINKSEC_SMOKE_ALLOW_FIXTURES') == 'true'
assert os.environ.get('GITHUB_ACTIONS') == 'true', 'Full-stack DR validation runs only on disposable GitHub runners'
os.umask(0o077)

repo = Path(__file__).resolve().parents[2]
spec_ops = importlib.util.spec_from_file_location('operations', repo / 'deploy/operations.py')
ops = importlib.util.module_from_spec(spec_ops)
spec_ops.loader.exec_module(ops)

spec_dr = importlib.util.spec_from_file_location('disaster_recovery', repo / 'deploy/disaster_recovery.py')
dr = importlib.util.module_from_spec(spec_dr)
spec_dr.loader.exec_module(dr)

parser = argparse.ArgumentParser()
parser.add_argument('--mode', choices=['sqlite', 'postgres'], required=True)
options = parser.parse_args()
mode = options.mode

evidence = repo / '.tmp' / ('dr-native-' + mode)
evidence.mkdir(parents=True, exist_ok=True)
result = {'mode': mode, 'passed': False, 'checks': [], 'drills': {}}


def checked(name):
    result['checks'].append(name)
    print('ok - ' + name, flush=True)


with tempfile.TemporaryDirectory(prefix='alinksec-dr-ci-') as directory:
    root = Path(directory)
    env_file = root / 'environment.env'
    env_file.write_text('')
    env_file.chmod(0o600)
    compose_file = repo / 'deploy/docker' / ('docker-compose.lite.yml' if mode == 'sqlite' else 'docker-compose.yml')
    ops_state = root / 'ops-state'
    dr_state = root / 'dr-state'

    ops_base = [
        sys.executable, '-B', str(repo / 'deploy/operations.py'),
        '--compose-file', str(compose_file),
        '--env-file', str(env_file),
        '--state-dir', str(ops_state),
        '--timeout', '90',
    ]
    dr_base = [
        sys.executable, '-B', str(repo / 'deploy/disaster_recovery.py'),
        '--compose-file', str(compose_file),
        '--env-file', str(env_file),
        '--state-dir', str(dr_state),
        '--timeout', '120',
    ]

    def sanitize_assert(text):
        for key in ('ALINKSEC_POSTGRES_PASSWORD', 'ALINKSEC_POSTGRES_APP_PASSWORD',
                    'ALINKSEC_BOOTSTRAP_ADMIN_PASSWORD', 'DR_ROTATED_PG_APP_PASSWORD'):
            secret = os.environ.get(key)
            assert not secret or secret not in text, 'Secret value leaked into command output'

    def run_cli(cmd, expected=0, env=None):
        completed = subprocess.run(cmd, capture_output=True, text=True, timeout=360, env=env)
        assert completed.returncode == expected, (cmd[1:], completed.returncode, completed.stderr, completed.stdout)
        sanitize_assert(completed.stdout + completed.stderr)
        return completed

    args = argparse.Namespace(compose_file=compose_file, env_file=env_file, state_dir=ops_state, timeout=90)
    deployment = ops.Deployment(args)
    assert deployment.mode == mode

    active_env_file = env_file
    active_env = dict(os.environ)

    def compose_cmd(*arguments, env=None):
        completed = subprocess.run(
            ['docker', 'compose', '--env-file', str(active_env_file), '-f', str(compose_file), *arguments],
            capture_output=True, text=True, timeout=180, env=env or active_env)
        assert completed.returncode == 0, (arguments, completed.stderr)
        return completed.stdout

    def current_container(service):
        cid = compose_cmd('ps', '--all', '--quiet', service).strip()
        assert cid, f'missing container for {service}'
        return cid

    def sql(statement):
        if mode == 'sqlite':
            completed = subprocess.run(
                ['docker', 'compose', '--env-file', str(active_env_file), '-f', str(compose_file),
                 '--profile', 'maintenance', 'run', '--rm', '-T', '--no-deps',
                 'sqlite-maintenance', '/data/alinksec.db', statement],
                capture_output=True, text=True, timeout=180, env=active_env)
            assert completed.returncode == 0, (statement, completed.stderr)
            return completed.stdout.strip()
        pg_id = current_container('postgres')
        owner = active_env.get('POSTGRES_USER', 'alinksec')
        return ops.run(
            ['docker', 'exec', '-i', pg_id, '/bin/sh', '-c',
             'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -X -U ' + owner +
             ' --dbname alinksec -v ON_ERROR_STOP=1 -Atc "$1"', 'sql', statement]).strip()

    def server_exec(*command):
        return ops.run(['docker', 'exec', current_container('server'), *command]).strip()

    def https_json(path, ca_path, token=None, body=None, resolve_host=None):
        curl_cmd = ['curl', '--fail', '--silent', '--show-error', '--cacert', str(ca_path)]
        host = resolve_host or '127.0.0.1'
        if resolve_host:
            curl_cmd += ['--resolve', f'{resolve_host}:8443:127.0.0.1']
        curl_cmd += ['-H', 'Content-Type: application/json']
        if token:
            curl_cmd += ['-H', 'Authorization: Bearer ' + token]
        if body is not None:
            curl_cmd += ['-d', json.dumps(body)]
        curl_cmd.append(f'https://{host}:8443{path}')
        completed = subprocess.run(curl_cmd, capture_output=True, text=True, timeout=20)
        assert completed.returncode == 0, (path, completed.stderr)
        parsed = json.loads(completed.stdout)
        assert parsed.get('code') == 0, (path, parsed)
        return parsed

    try:
        # 1. Seed pre-disaster DB state, uploaded material, platform CA-signed Agent cert, and admin JWT.
        ca_crt_path = root / 'pre-ca.crt'
        ca_key_path = root / 'pre-ca.key'
        compose_cmd('cp', 'server:/app/data/certs/ca.crt', str(ca_crt_path))
        compose_cmd('cp', 'server:/app/data/certs/ca.key', str(ca_key_path))
        ca_hash = hashlib.sha256(ca_crt_path.read_bytes()).hexdigest()

        agent_key = root / 'pre-agent.key'
        agent_csr = root / 'pre-agent.csr'
        agent_crt = root / 'pre-agent.crt'
        agent_ext = root / 'pre-agent.ext'
        agent_ext.write_text('basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=clientAuth\n')
        subprocess.run(['openssl', 'ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', str(agent_key)], check=True)
        subprocess.run(['openssl', 'req', '-new', '-key', str(agent_key), '-subj', '/CN=dr-agent-001', '-out', str(agent_csr)], check=True)
        subprocess.run([
            'openssl', 'x509', '-req', '-in', str(agent_csr),
            '-CA', str(ca_crt_path), '-CAkey', str(ca_key_path), '-CAcreateserial',
            '-extfile', str(agent_ext),
            '-out', str(agent_crt), '-days', '30',
        ], check=True)

        serial_out = subprocess.check_output(['openssl', 'x509', '-in', str(agent_crt), '-serial', '-noout'], text=True)
        agent_serial = serial_out.split('=', 1)[1].strip().lstrip('0').lower() or '0'

        server_exec('/bin/sh', '-c',
                    'printf %s "dr-material-v1" > /app/data/dr-material.bin; '
                    'chmod 640 /app/data/dr-material.bin; chown 1001:1001 /app/data/dr-material.bin')
        sql("CREATE TABLE IF NOT EXISTS ci_dr_probe(value TEXT NOT NULL); "
            "DELETE FROM ci_dr_probe; INSERT INTO ci_dr_probe VALUES ('dr-before');")
        sql("INSERT INTO t_agent(agent_id, hostname, ip, os_type, os_version, arch, status, cert_serial, identity_contract) "
            f"VALUES ('dr-agent-001', 'dr-host-before', '127.0.0.1', 1, 'ubuntu24', 'amd64', 1, '{agent_serial}', 1);")

        pre_jwt = https_json(
            '/api/auth/login', ca_crt_path,
            body={'username': 'admin', 'password': os.environ['ALINKSEC_BOOTSTRAP_ADMIN_PASSWORD']},
        )['data']['token']
        print('::add-mask::' + pre_jwt, flush=True)

        jwt_sha_before = server_exec('sha256sum', '/app/data/jwt.secret').split()[0]
        snapshot = root / 'backups' / 'dr-golden'
        run_cli([*ops_base, 'backup', str(snapshot)])
        inspect_res = json.loads(run_cli([*dr_base, 'inspect-snapshot', str(snapshot)]).stdout)
        assert inspect_res['verified'] and inspect_res['caSha256'] == ca_hash and inspect_res['jwtSha256'] == jwt_sha_before
        checked('golden snapshot created and verified offline with CA and JWT fingerprints')

        # 2. Drill 1 (cold-restore): stop services, corrupt CA + DB, confirm online restore rejects, then cold-restore.
        compose_cmd('stop', 'web', 'server')
        run_cli([*ops_base, 'restore', str(snapshot), '--yes'], expected=1)
        # Write garbage into /app/data volume and DB using the already-built server image (zero external pull).
        corrupt_helper = 'alinksec-dr-corrupt-' + mode
        server_image = os.environ.get('ALINKSEC_SERVER_IMAGE', 'alinksec-server:latest')
        subprocess.run([
            'docker', 'run', '--rm', '--name', corrupt_helper, '--network=none', '--user', '0:0',
            '--volumes-from', current_container('server'), '--entrypoint', '/bin/sh', server_image, '-c',
            'printf CORRUPT > /app/data/certs/ca.crt; rm -f /app/data/jwt.secret; '
            + ('printf BROKEN > /app/data/alinksec.db' if mode == 'sqlite' else 'true')
        ], check=True)
        if mode == 'postgres':
            sql('DROP TABLE IF EXISTS ci_dr_probe;')

        quarantine = root / 'quarantine'
        cold_out = json.loads(run_cli([
            *dr_base, 'cold-restore', str(snapshot), '--yes', '--quarantine-dir', str(quarantine),
        ]).stdout)
        assert cold_out['completed'] == 'cold-restore'
        assert cold_out['caSha256'] == ca_hash and cold_out['persistedJwtPreserved']
        assert (quarantine / 'quarantine-server-data.tar').is_file()
        assert sql('SELECT value FROM ci_dr_probe') == 'dr-before'
        assert server_exec('cat', '/app/data/dr-material.bin') == 'dr-material-v1'
        assert server_exec('stat', '-c', '%u:%g:%a', '/app/data/dr-material.bin') == '1001:1001:640'
        hosts_resp = https_json('/api/hosts?keyword=dr-agent-001&page=1&size=20', ca_crt_path, token=pre_jwt)
        assert any(row['agent_id'] == 'dr-agent-001' for row in hosts_resp['data']['list'])
        result['drills']['coldRestore'] = {
            'rpoSeconds': cold_out['rpoSeconds'],
            'rtoSeconds': cold_out['rtoSeconds'],
        }
        checked('cold-restore recovers stopped and corrupted server volumes and database')

        # 3. Drill 2 (new-host): total host loss, changed HOST_IP, rotated Postgres app password, --reissue-server-cert.
        compose_cmd('down', '-v', '--remove-orphans')
        new_public_host = 'dr-recovered.example.test'
        new_env_file = root / 'new-host.env'
        rotated_app_pw = 'dr-rotated-pg-app-password-9876'
        os.environ['DR_ROTATED_PG_APP_PASSWORD'] = rotated_app_pw
        print('::add-mask::' + rotated_app_pw, flush=True)
        new_env_file.write_text(
            f'HOST_IP={new_public_host}\n'
            f'ALINKSEC_POSTGRES_APP_PASSWORD={rotated_app_pw}\n'
        )
        new_env_file.chmod(0o600)
        new_host_env = {
            **os.environ,
            'HOST_IP': new_public_host,
            'ALINKSEC_POSTGRES_APP_PASSWORD': rotated_app_pw,
        }
        active_env_file = new_env_file
        active_env = new_host_env
        dr_new_base = [
            sys.executable, '-B', str(repo / 'deploy/disaster_recovery.py'),
            '--compose-file', str(compose_file),
            '--env-file', str(new_env_file),
            '--state-dir', str(dr_state),
            '--timeout', '120',
        ]
        # Refuses changed HOST_IP without --reissue-server-cert.
        run_cli([*dr_new_base, 'new-host', str(snapshot), '--yes'], expected=1, env=new_host_env)
        new_out = json.loads(run_cli([
            *dr_new_base, 'new-host', str(snapshot), '--reissue-server-cert', '--yes',
        ], env=new_host_env).stdout)
        assert new_out['completed'] == 'new-host' and new_out['reissuedServerCert']
        assert new_out['caSha256'] == ca_hash and new_out['persistedJwtPreserved']

        reissued_crt = root / 'reissued-server.crt'
        subprocess.run([
            'docker', 'compose', '--env-file', str(new_env_file), '-f', str(compose_file),
            'cp', 'server:/app/data/certs/server.crt', str(reissued_crt),
        ], check=True, env=new_host_env)
        san_text = subprocess.check_output(['openssl', 'x509', '-in', str(reissued_crt), '-noout', '-ext', 'subjectAltName'], text=True)
        assert f'DNS:{new_public_host}' in san_text, san_text

        mtls = None
        for _attempt in range(15):
            mtls = subprocess.run([
                'openssl', 's_client', '-connect', '127.0.0.1:9443',
                '-CAfile', str(ca_crt_path),
                '-verify_hostname', new_public_host,
                '-cert', str(agent_crt), '-key', str(agent_key),
                '-verify_return_error',
            ], input='Q\n', capture_output=True, text=True, timeout=20)
            if mtls.returncode == 0 and 'Verify return code: 0 (ok)' in mtls.stdout:
                break
            time.sleep(1)
        assert mtls is not None and mtls.returncode == 0, (mtls.stdout, mtls.stderr)
        assert 'Verify return code: 0 (ok)' in mtls.stdout, mtls.stdout

        new_hosts_resp = https_json(
            '/api/hosts?keyword=dr-agent-001&page=1&size=20',
            ca_crt_path, token=pre_jwt, resolve_host=new_public_host)
        assert any(row['agent_id'] == 'dr-agent-001' for row in new_hosts_resp['data']['list'])
        assert sql('SELECT value FROM ci_dr_probe') == 'dr-before'
        if mode == 'postgres':
            assert sql("SELECT NOT has_schema_privilege('alinksec_app','public','CREATE') AND "
                       "NOT has_table_privilege('alinksec_app','public.t_schema_migration','SELECT')") == 't'
        result['drills']['newHost'] = {
            'rpoSeconds': new_out['rpoSeconds'],
            'rtoSeconds': new_out['rtoSeconds'],
            'reissuedSanVerified': True,
            'agentMtlsHandshakeOk': True,
            'preDisasterJwtAccepted': True,
        }
        checked('new-host bootstraps from zero with rotated passwords, reissued SAN, pre-disaster Agent mTLS and JWT')

        # 4. Drill 3 (SIGKILL mid-recovery + resume): wrap docker to SIGKILL after server-data upload, then resume.
        wrapper_dir = root / 'kill-bin'
        wrapper_dir.mkdir()
        real_docker = shutil.which('docker')
        marker = root / 'dr-sigkill-marker'
        wrapper_docker = wrapper_dir / 'docker'
        wrapper_docker.write_text(
            '#!' + sys.executable + '\n'
            'import os, signal, subprocess, sys\n'
            'args = sys.argv[1:]\n'
            f'real = {real_docker!r}\n'
            f'marker = {str(marker)!r}\n'
            "if args[:2] == ['cp', '-'] and args[-1].endswith(':/app/data') and not os.path.exists(marker):\n"
            '    subprocess.run([real, *args], check=True)\n'
            '    open(marker, "x").close()\n'
            '    os.kill(os.getppid(), signal.SIGKILL)\n'
            '    sys.exit(0)\n'
            'os.execv(real, [real, *args])\n'
        )
        wrapper_docker.chmod(0o700)
        run_cli([
            *dr_new_base, 'cold-restore', str(snapshot), '--reissue-server-cert', '--yes',
        ], expected=-9, env={**new_host_env, 'PATH': str(wrapper_dir) + os.pathsep + new_host_env['PATH']})
        assert marker.exists() and (dr_state / 'dr-pending.json').is_file()
        for svc in ('server', 'web'):
            running = ops.run(['docker', 'inspect', '--format', '{{.State.Running}}', current_container(svc)]).strip()
            assert running == 'false', (svc, running)

        resume_out = json.loads(run_cli([*dr_new_base, 'resume', '--yes'], env=new_host_env).stdout)
        assert resume_out['resumed'] and not (dr_state / 'dr-pending.json').exists()
        assert ops.run(['docker', 'ps', '--all', '--quiet', '--filter', 'name=^/alinksec-dr-']).strip() == ''
        assert sql('SELECT value FROM ci_dr_probe') == 'dr-before'
        assert server_exec('sha256sum', '/app/data/certs/ca.crt').split()[0] == ca_hash
        result['drills']['interruptedResume'] = {'rtoSeconds': resume_out['rtoSeconds']}
        checked('SIGKILL mid-recovery leaves services stopped and resume --yes restores clean healthy state')

        result.update(
            passed=True,
            caSha256=ca_hash,
            jwtSha256=jwt_sha_before,
            remainingDrHelpers=0,
        )
    finally:
        (evidence / 'result.json').write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')

print(json.dumps(result, ensure_ascii=False))
