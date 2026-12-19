#!/usr/bin/env python3
"""Real Docker Compose E2E smoke drill for BKL-048 platform health API & external watchdog."""
import http.server
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

assert os.environ.get('ALINKSEC_SMOKE_ALLOW_FIXTURES') == 'true'
assert os.environ.get('GITHUB_ACTIONS') == 'true', 'Runs only against disposable CI Docker Compose stack'
os.umask(0o077)

repo = Path(__file__).resolve().parents[2]
compose_file = repo / 'deploy/docker/docker-compose.yml'
ca_file = Path(os.environ['ALINKSEC_SMOKE_CA_FILE'])
admin_password = os.environ['ALINKSEC_BOOTSTRAP_ADMIN_PASSWORD']
evidence = repo / '.tmp' / 'ops-health-smoke'
evidence.mkdir(parents=True, exist_ok=True)


def compose(*args):
    completed = subprocess.run(
        ['docker', 'compose', '-f', str(compose_file), *args],
        capture_output=True, text=True, timeout=180,
    )
    assert completed.returncode == 0, (args, completed.stderr)
    return completed.stdout


def api_call(path, method='GET', token=None, body=None, expected_status=200):
    cmd = ['curl', '--silent', '--show-error', '--cacert', str(ca_file),
           '-w', '\n%{http_code}', '-X', method, '-H', 'Content-Type: application/json']
    if token:
        cmd += ['-H', 'Authorization: Bearer ' + token]
    if body is not None:
        cmd += ['-d', json.dumps(body)]
    cmd.append('https://127.0.0.1:8443' + path)
    completed = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    assert completed.returncode == 0, (path, completed.stderr)
    body_text, code_str = completed.stdout.rsplit('\n', 1)
    status = int(code_str.strip())
    assert status == expected_status, (path, status, body_text)
    return status, body_text


webhook_events = []
heartbeats = []


class SinkHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get('Content-Length', '0'))
        webhook_events.append(json.loads(self.rfile.read(length).decode('utf-8')))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"errcode":0}')

    def do_GET(self):
        heartbeats.append(self.path)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'ok')

    def log_message(self, *_args):
        return


sink = http.server.ThreadingHTTPServer(('127.0.0.1', 0), SinkHandler)
sink_thread = threading.Thread(target=sink.serve_forever, daemon=True)
sink_thread.start()

result = {'passed': False, 'checks': []}
try:
    api_call('/api/ops/health', expected_status=401)
    _, login_body = api_call('/api/auth/login', method='POST', body={'username': 'admin', 'password': admin_password})
    admin_token = json.loads(login_body)['data']['token']
    print('::add-mask::' + admin_token, flush=True)

    # 1. Verify /api/ops/health, /api/ops/health/check, and /api/ops/health/prometheus
    _, snap_body = api_call('/api/ops/health', token=admin_token)
    snap = json.loads(snap_body)['data']
    assert snap['overall'] == 'ok', snap
    assert set(snap['checks'].keys()) == {'database', 'disk', 'queue', 'audit', 'engines', 'certificates', 'backup', 'retention'}
    assert snap['checks']['backup']['status'] == 'external'
    assert snap['checks']['retention']['status'] == 'ok'
    assert snap['checks']['certificates']['status'] == 'ok'
    assert isinstance(snap.get('assetFreshness'), list) and len(snap['assetFreshness']) == 6
    assert isinstance(snap.get('agentRuntimeHealth'), dict)
    assert snap['agentRuntimeHealth']['queryError'] == ''
    result['checks'].append('ops health snapshot reports ok with all 8 domains, asset freshness and agent runtime health')

    _, check_body = api_call('/api/ops/health/check', method='POST', token=admin_token, body={})
    assert json.loads(check_body)['data']['overall'] == 'ok'

    _, prom_body = api_call('/api/ops/health/prometheus', token=admin_token)
    assert 'alinksec_platform_health_overall 0' in prom_body
    assert 'alinksec_platform_agent_certs_expired 0' in prom_body
    assert 'alinksec_platform_asset_collection_hosts{category="ports",state="complete"}' in prom_body
    assert 'alinksec_platform_agent_runtime_hosts{state="queue_pressure"}' in prom_body
    result['checks'].append('manual ops health check and prometheus endpoint succeed')

    with tempfile.TemporaryDirectory(prefix='alinksec-watchdog-ci-') as directory:
        root = Path(directory)
        state_dir = root / 'wd-state'
        token_file = root / 'ops.token'
        token_file.write_text(admin_token + '\n', encoding='utf-8')
        token_file.chmod(0o600)
        webhook_file = root / 'webhook.url'
        webhook_file.write_text(f'http://127.0.0.1:{sink.server_address[1]}/hook\n', encoding='utf-8')
        webhook_file.chmod(0o600)
        heartbeat_file = root / 'heartbeat.url'
        heartbeat_file.write_text(f'http://127.0.0.1:{sink.server_address[1]}/ping\n', encoding='utf-8')
        heartbeat_file.chmod(0o600)
        prom_out = root / 'watchdog.prom'

        wd_base = [
            sys.executable, '-B', str(repo / 'deploy/health_watchdog.py'),
            '--state-dir', str(state_dir),
            'check',
            '--base-url', 'https://127.0.0.1:8443',
            '--ca-cert', str(ca_file),
            '--ops-health-token-file', str(token_file),
            '--disk-path', str(repo),
            '--compose-file', str(compose_file),
            '--compose-service', 'postgres',
            '--compose-service', 'server',
            '--compose-service', 'web',
            '--webhook-url-file', str(webhook_file),
            '--heartbeat-url-file', str(heartbeat_file),
            '--textfile-out', str(prom_out),
        ]

        # 2. Healthy watchdog run -> exit 0, heartbeat hit, zero alerts.
        run_ok = subprocess.run(wd_base, capture_output=True, text=True, timeout=60)
        assert run_ok.returncode == 0, (run_ok.returncode, run_ok.stdout, run_ok.stderr)
        assert admin_token not in run_ok.stdout + run_ok.stderr
        assert len(heartbeats) == 1 and len(webhook_events) == 0
        assert 'alinksec_watchdog_overall 0' in prom_out.read_text(encoding='utf-8')
        result['checks'].append('external watchdog passes on healthy live stack and sends dead-mans-switch heartbeat')

        # 3. Stop server container -> platform dead -> external watchdog MUST exit 2, fire FIRING webhook, suppress heartbeat.
        compose('stop', 'server')
        run_down = subprocess.run(wd_base, capture_output=True, text=True, timeout=60)
        assert run_down.returncode == 2, (run_down.returncode, run_down.stdout, run_down.stderr)
        assert len(heartbeats) == 1
        assert len(webhook_events) == 1
        assert webhook_events[0]['alinksecWatchdog']['event'] == 'FIRING'
        result['checks'].append('external watchdog detects stopped server externally, fires FIRING webhook, suppresses heartbeat')

        # 4. Restart server container & wait ready -> watchdog exits 0, sends RESOLVED webhook, resumes heartbeat.
        compose('start', 'server')
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            ready = subprocess.run(
                ['curl', '--silent', '--cacert', str(ca_file), 'https://127.0.0.1:8443/api/ready'],
                capture_output=True, text=True, timeout=10,
            )
            if ready.returncode == 0 and '"ready":true' in ready.stdout.replace(' ', ''):
                break
            time.sleep(2)
        else:
            raise AssertionError('server failed to return /api/ready=true after restart')

        run_rec = subprocess.run(wd_base, capture_output=True, text=True, timeout=60)
        assert run_rec.returncode == 0, (run_rec.returncode, run_rec.stdout, run_rec.stderr)
        assert len(heartbeats) == 2
        assert len(webhook_events) == 2
        assert webhook_events[1]['alinksecWatchdog']['event'] == 'RESOLVED'
        result['checks'].append('external watchdog confirms recovery, fires RESOLVED webhook, resumes heartbeat')

    result['passed'] = True
finally:
    sink.shutdown()
    sink.server_close()
    sink_thread.join(timeout=3)
    (evidence / 'result.json').write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')

print(json.dumps(result, ensure_ascii=False))
