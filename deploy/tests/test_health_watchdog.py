#!/usr/bin/env python3
"""Unit and fault-injection tests for deploy/health_watchdog.py (BKL-048)."""
import datetime as dt
import hashlib
import http.server
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socketserver
import tempfile
import threading
import unittest
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('health_watchdog', REPO / 'deploy/health_watchdog.py')
WD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(WD)


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


class _MockServer:
    def __init__(self, handler):
        self.server = _ThreadingHTTPServer(('127.0.0.1', 0), handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self):
        return f'http://127.0.0.1:{self.port}'

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)


class HealthWatchdogTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='alinksec-wd-test-'))
        self.state_dir = self.tmp / 'state'
        self.ops_dir = self.tmp / 'ops-state'
        self.backup_dir = self.tmp / 'backups'
        self.ops_dir.mkdir(parents=True)
        self.backup_dir.mkdir(parents=True)

        self.platform_state = {
            'health_status': 200,
            'ready_status': 200,
            'ready_flag': True,
            'ops_overall': 'ok',
            'ops_checks': None,
        }
        self.webhook_events = []
        self.heartbeats = []
        state = self.platform_state
        webhooks = self.webhook_events
        heartbeats = self.heartbeats

        class PlatformHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == '/api/health':
                    self.send_response(state['health_status'])
                    self.end_headers()
                    self.wfile.write(b'{"code":0,"data":null}')
                elif self.path == '/api/ready':
                    self.send_response(state['ready_status'])
                    self.end_headers()
                    body = json.dumps({'ready': state['ready_flag']}).encode()
                    self.wfile.write(body)
                elif self.path == '/api/ops/health':
                    self.send_response(200)
                    self.end_headers()
                    payload = {'overall': state['ops_overall']}
                    if state.get('ops_checks') is not None:
                        payload['checks'] = state['ops_checks']
                    body = json.dumps({'code': 0, 'data': payload}).encode()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, *_args):
                return

        class SinkHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get('Content-Length', '0'))
                raw = self.rfile.read(length).decode('utf-8')
                webhooks.append(json.loads(raw))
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

        self.platform_srv = _MockServer(PlatformHandler)
        self.sink_srv = _MockServer(SinkHandler)

        self.token_file = self.tmp / 'ops.token'
        self.token_file.write_text('secret-ops-jwt-token-value\n', encoding='utf-8')
        self.webhook_file = self.tmp / 'webhook.url'
        self.webhook_file.write_text(f'{self.sink_srv.url}/webhook?secret=super-secret-hook\n', encoding='utf-8')
        self.heartbeat_file = self.tmp / 'heartbeat.url'
        self.heartbeat_file.write_text(f'{self.sink_srv.url}/ping?token=super-secret-ping\n', encoding='utf-8')
        if os.name == 'posix':
            for p in (self.token_file, self.webhook_file, self.heartbeat_file):
                p.chmod(0o600)

        self._write_healthy_schedule(dt.datetime(2026, 12, 6, 12, 0, tzinfo=dt.timezone.utc))

    def tearDown(self):
        self.platform_srv.close()
        self.sink_srv.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write_healthy_schedule(self, now):
        point_id = 'scheduled-20261206T110000Z-' + 'a' * 32
        point_dir = self.backup_dir / point_id
        point_dir.mkdir(parents=True, exist_ok=True)
        manifest = point_dir / 'manifest.json'
        manifest.write_text(json.dumps({'createdAt': (now - dt.timedelta(minutes=30)).isoformat()}), encoding='utf-8')
        digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
        schedule = {
            'format': 1,
            'enabled': True,
            'intervalMinutes': 1440,
            'keep': 7,
            'backupDirectory': str(self.backup_dir),
            'lastSuccessAt': (now - dt.timedelta(minutes=30)).isoformat(),
            'failures': 0,
            'points': [{'id': point_id, 'completedAt': (now - dt.timedelta(minutes=30)).isoformat(), 'manifestSha256': digest}],
        }
        (self.ops_dir / 'schedule.json').write_text(json.dumps(schedule), encoding='utf-8')
        return manifest

    def _args(self, *extra_args):
        parser = WD.build_parser()
        argv = [
            '--state-dir', str(self.state_dir),
            'check',
            '--base-url', self.platform_srv.url,
            '--ops-health-token-file', str(self.token_file),
            '--disk-path', str(self.tmp),
            '--operations-state-dir', str(self.ops_dir),
            '--require-backup-schedule',
            '--webhook-url-file', str(self.webhook_file),
            '--heartbeat-url-file', str(self.heartbeat_file),
            '--textfile-out', str(self.tmp / 'alinksec_watchdog.prom'),
            '--write-backup-status-file', str(self.tmp / 'backup-status.json'),
        ]
        argv.extend(str(val) for val in extra_args)
        return parser.parse_args(argv)

    def test_healthy_baseline_sends_heartbeat_and_prometheus(self):
        now = dt.datetime(2026, 12, 6, 12, 0, tzinfo=dt.timezone.utc)
        code, res = WD.run_check(self._args(), now=now)
        self.assertEqual(code, 0)
        self.assertEqual(res['overall'], 'ok')
        self.assertTrue(res['heartbeatSent'])
        self.assertEqual(self.webhook_events, [])
        self.assertEqual(len(self.heartbeats), 1)
        prom = (self.tmp / 'alinksec_watchdog.prom').read_text(encoding='utf-8')
        self.assertIn('alinksec_watchdog_overall 0', prom)
        self.assertIn('alinksec_watchdog_check_status{check="backup"} 0', prom)
        backup_status = json.loads((self.tmp / 'backup-status.json').read_text(encoding='utf-8'))
        self.assertEqual(backup_status['status'], 'ok')
        state_text = (self.state_dir / 'watchdog-state.json').read_text(encoding='utf-8')
        self.assertNotIn('super-secret-hook', state_text)
        self.assertNotIn('super-secret-ping', state_text)
        self.assertNotIn('secret-ops-jwt-token-value', state_text)

    def test_platform_crash_and_recovery_fires_external_alerts_and_suppresses_heartbeat(self):
        now = dt.datetime(2026, 12, 6, 12, 0, tzinfo=dt.timezone.utc)
        # Simulate total platform outage by stopping the mock HTTP server.
        self.platform_srv.close()
        code, res = WD.run_check(self._args(), now=now)
        self.assertEqual(code, 2)
        self.assertEqual(res['overall'], 'critical')
        self.assertEqual(res['notificationSent'], 'FIRING')
        self.assertFalse(res['heartbeatSent'])
        self.assertEqual(len(self.heartbeats), 0)
        self.assertEqual(len(self.webhook_events), 1)
        self.assertEqual(self.webhook_events[0]['alinksecWatchdog']['event'], 'FIRING')
        self.assertNotIn('super-secret-hook', json.dumps(self.webhook_events[0]))

        # Repeat within repeat_seconds should NOT spam another FIRING webhook.
        code2, res2 = WD.run_check(self._args('--repeat-seconds', '900'), now=now + dt.timedelta(seconds=60))
        self.assertEqual(code2, 2)
        self.assertEqual(res2['notificationSent'], '')
        self.assertEqual(len(self.webhook_events), 1)

        # Restart a replacement server on the same port? Easier: point --base-url at a fresh healthy mock server.
        restarted_state = self.platform_state

        class RecoveredHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == '/api/health':
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"code":0}')
                elif self.path == '/api/ready':
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"ready":true}')
                else:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(json.dumps({'code': 0, 'data': {'overall': restarted_state['ops_overall']}}).encode())

            def log_message(self, *_args):
                return

        self.platform_srv = _MockServer(RecoveredHandler)
        code3, res3 = WD.run_check(self._args(), now=now + dt.timedelta(seconds=120))
        self.assertEqual(code3, 0)
        self.assertEqual(res3['notificationSent'], 'RESOLVED')
        self.assertTrue(res3['heartbeatSent'])
        self.assertEqual(len(self.webhook_events), 2)
        self.assertEqual(self.webhook_events[1]['alinksecWatchdog']['event'], 'RESOLVED')
        self.assertEqual(len(self.heartbeats), 1)

    def test_ready_503_and_severity_escalation_and_backup_faults(self):
        now = dt.datetime(2026, 12, 6, 12, 0, tzinfo=dt.timezone.utc)
        # Degraded ops status first -> fires FIRING (degraded)
        self.platform_state['ops_overall'] = 'degraded'
        code, res = WD.run_check(self._args(), now=now)
        self.assertEqual(code, 1)
        self.assertEqual(res['notificationSent'], 'FIRING')

        # Escalate to critical via /api/ready=503 -> fires FIRING again even inside repeat window
        self.platform_state['ready_status'] = 503
        self.platform_state['ready_flag'] = False
        code2, res2 = WD.run_check(self._args('--repeat-seconds', '900'), now=now + dt.timedelta(seconds=30))
        self.assertEqual(code2, 2)
        self.assertEqual(res2['notificationSent'], 'FIRING')
        self.assertEqual(len(self.webhook_events), 2)

        # Backup manifest tamper and interrupted journal detection
        self.platform_state['ready_status'] = 200
        self.platform_state['ready_flag'] = True
        self.platform_state['ops_overall'] = 'ok'
        manifest = next(self.backup_dir.glob('*/manifest.json'))
        manifest.write_text('{"tampered":true}', encoding='utf-8')
        b_tamper = WD.check_backup_schedule(self.ops_dir, True, 0, now)
        self.assertEqual(b_tamper['status'], 'critical')
        self.assertEqual(b_tamper['reason'], 'backup_manifest_mismatch')

        (self.ops_dir / 'journal.json').write_text('{}', encoding='utf-8')
        b_journal = WD.check_backup_schedule(self.ops_dir, True, 0, now)
        self.assertEqual(b_journal['status'], 'critical')
        self.assertTrue(b_journal['interruptedJournal'])

    def test_disk_usage_thresholds(self):
        with mock.patch.object(WD.shutil, 'disk_usage', return_value=shutil._ntuple_diskusage(1000 * 1024 * 1024, 960 * 1024 * 1024, 40 * 1024 * 1024)):
            res = WD.check_disks([str(self.tmp)], 85, 95, 512, 128)
            self.assertEqual(res['status'], 'critical')
            self.assertEqual(res['reason'], 'disk_space_critical')

    def test_ops_health_root_cause_domains_forwarded_to_webhook(self):
        now = dt.datetime(2026, 12, 6, 12, 0, tzinfo=dt.timezone.utc)
        self.platform_state['ops_overall'] = 'critical'
        self.platform_state['ops_checks'] = {
            'database': {'status': 'ok', 'reason': 'database_healthy'},
            'certificates': {'status': 'critical', 'reason': 'agent_cert_expiring_7d'},
            'disk': {'status': 'degraded', 'reason': 'disk_high'},
        }
        code, res = WD.run_check(self._args(), now=now)
        self.assertEqual(code, 2)
        ops = res['checks']['platform_ops']
        self.assertIn('certificates(agent_cert_expiring_7d)', ops['reason'])
        self.assertIn('disk(disk_high)', ops['failingDomains'])
        self.assertEqual(len(self.webhook_events), 1)
        self.assertIn('certificates(agent_cert_expiring_7d)', self.webhook_events[0]['text']['content'])


if __name__ == '__main__':
    unittest.main()
