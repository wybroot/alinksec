#!/usr/bin/env python3
"""Host-independent external watchdog for ALinkSec platform health and backups (BKL-048).

Runs outside the application JVM/container (e.g. via systemd timer) so platform
process crashes, database outages, disk exhaustion, or interrupted backups are
detected and alerted externally without relying on the platform itself.
"""
import argparse
import datetime as dt
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows unit test fallback
    fcntl = None

try:
    import syslog
except ImportError:  # pragma: no cover - Windows unit test fallback
    syslog = None

STATUS_RANK = {'ok': 0, 'degraded': 1, 'critical': 2}


class WatchdogError(RuntimeError):
    """Safe user-facing error whose message never contains secrets."""


def utc_now():
    return dt.datetime.now(dt.timezone.utc)


def parse_utc(value):
    text = str(value).replace('Z', '+00:00')
    if hasattr(dt.datetime, 'fromisoformat'):
        parsed = dt.datetime.fromisoformat(text)
    else:  # Python 3.6 compatibility for local unit tests
        if len(text) >= 6 and text[-3] == ':' and text[-6] in ('+', '-'):
            text = text[:-3] + text[-2:]
        fmt = '%Y-%m-%dT%H:%M:%S.%f%z' if '.' in text else '%Y-%m-%dT%H:%M:%S%z'
        parsed = dt.datetime.strptime(text, fmt)
    if parsed.tzinfo is None:
        raise ValueError('Timestamp lacks timezone')
    return parsed.astimezone(dt.timezone.utc)


def ensure_private_dir(path):
    path.mkdir(parents=True, exist_ok=True)
    if os.name == 'posix':
        path.chmod(0o700)


def atomic_write_text(path, content, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f'.{path.name}.tmp.{os.getpid()}'
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        if os.name == 'posix':
            os.chmod(str(tmp), mode)
        os.replace(str(tmp), str(path))
    except BaseException:
        if tmp.exists():
            tmp.unlink()
        raise


def atomic_write_json(path, payload, mode=0o600):
    atomic_write_text(path, json.dumps(payload, ensure_ascii=False, indent=2) + '\n', mode=mode)


def read_secret_value(direct_value, file_path, label):
    if direct_value and file_path:
        raise WatchdogError(f'Specify either --{label} or --{label}-file, not both')
    if direct_value:
        return direct_value.strip()
    if not file_path:
        return ''
    path = Path(file_path)
    if path.is_symlink() or not path.is_file():
        raise WatchdogError(f'{label} file is missing or symbolic')
    info = path.stat()
    if info.st_size > 8192:
        raise WatchdogError(f'{label} file exceeds size limit')
    if os.name == 'posix' and info.st_mode & 0o077 != 0:
        raise WatchdogError(f'{label} file permissions must not allow group/other access')
    return path.read_text(encoding='utf-8').strip()


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


class _ResolveHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects to an explicit IP/host while keeping URL SNI/Host."""

    def __init__(self, url_host, port, connect_host, timeout, context):
        super().__init__(url_host, port=port, timeout=timeout, context=context)
        self._connect_host = connect_host
        self._sni_host = url_host

    def connect(self):
        sock = socket.create_connection((self._connect_host, self.port), self.timeout, self.source_address)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self._sni_host)
        except BaseException:
            sock.close()
            raise


def http_request(url, method='GET', body=None, headers=None, ca_cert=None, resolve_host=None, timeout=10):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname:
        raise WatchdogError('Unsupported or invalid URL scheme')
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    target_path = parsed.path or '/'
    if parsed.query:
        target_path += '?' + parsed.query
    connect_host = resolve_host or parsed.hostname
    req_headers = dict(headers or {})
    req_headers.setdefault('Host', parsed.netloc)
    req_headers.setdefault('User-Agent', 'alinksec-watchdog/1.0')

    if parsed.scheme == 'https':
        ctx = ssl.create_default_context(cafile=str(ca_cert) if ca_cert else None)
        conn = _ResolveHTTPSConnection(parsed.hostname, port, connect_host, timeout, ctx)
    else:
        conn = http.client.HTTPConnection(connect_host, port=port, timeout=timeout)

    try:
        conn.request(method, target_path, body=body, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read(1024 * 1024)
        return resp.status, raw.decode('utf-8', errors='replace')
    finally:
        conn.close()


def check_platform_http(base_url, ca_cert=None, resolve_host=None, timeout=10, ops_token=''):
    checks = {}
    base = base_url.rstrip('/')

    try:
        status, body = http_request(base + '/api/health', ca_cert=ca_cert, resolve_host=resolve_host, timeout=timeout)
        parsed = json.loads(body)
        if status == 200 and parsed.get('code') == 0:
            checks['platform_http'] = {'status': 'ok', 'reason': 'http_health_ok', 'httpStatus': status}
        else:
            checks['platform_http'] = {'status': 'critical', 'reason': f'http_health_status_{status}', 'httpStatus': status}
    except Exception as exc:
        checks['platform_http'] = {'status': 'critical', 'reason': f'http_unreachable:{type(exc).__name__}'}

    try:
        status, body = http_request(base + '/api/ready', ca_cert=ca_cert, resolve_host=resolve_host, timeout=timeout)
        parsed = json.loads(body)
        if status == 200 and parsed.get('ready') is True:
            checks['platform_ready'] = {'status': 'ok', 'reason': 'ready_ok', 'httpStatus': status}
        else:
            checks['platform_ready'] = {'status': 'critical', 'reason': f'not_ready_http_{status}', 'httpStatus': status}
    except Exception as exc:
        checks['platform_ready'] = {'status': 'critical', 'reason': f'ready_probe_failed:{type(exc).__name__}'}

    if ops_token:
        try:
            status, body = http_request(
                base + '/api/ops/health',
                headers={'Authorization': 'Bearer ' + ops_token},
                ca_cert=ca_cert,
                resolve_host=resolve_host,
                timeout=timeout,
            )
            parsed = json.loads(body)
            if status == 200 and parsed.get('code') == 0 and isinstance(parsed.get('data'), dict):
                data = parsed['data']
                overall = str(data.get('overall', 'critical'))
                if overall not in STATUS_RANK:
                    overall = 'critical'
                failing_domains = []
                server_checks = data.get('checks')
                if isinstance(server_checks, dict):
                    for key, item in server_checks.items():
                        if isinstance(item, dict) and str(item.get('status', '')) in ('degraded', 'critical'):
                            sub_reason = str(item.get('reason') or item.get('status'))
                            failing_domains.append(f'{key}({sub_reason})')
                reason = f'server_ops_{overall}'
                if failing_domains and overall != 'ok':
                    reason = f'{reason}:' + ','.join(failing_domains[:5])
                entry = {
                    'status': overall,
                    'reason': reason,
                    'httpStatus': status,
                }
                if failing_domains:
                    entry['failingDomains'] = failing_domains
                checks['platform_ops'] = entry
            else:
                checks['platform_ops'] = {'status': 'critical', 'reason': f'ops_api_http_{status}', 'httpStatus': status}
        except Exception as exc:
            checks['platform_ops'] = {'status': 'critical', 'reason': f'ops_api_failed:{type(exc).__name__}'}

    return checks


def check_grpc_tls(target, ca_cert=None, sni_host=None, timeout=10):
    if ':' not in target:
        return {'status': 'critical', 'reason': 'invalid_grpc_target'}
    host, raw_port = target.rsplit(':', 1)
    try:
        port = int(raw_port)
    except ValueError:
        return {'status': 'critical', 'reason': 'invalid_grpc_port'}
    ctx = ssl.create_default_context(cafile=str(ca_cert) if ca_cert else None)
    server_name = sni_host or host
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=server_name) as tls_sock:
                tls_sock.getpeercert()
        return {'status': 'ok', 'reason': 'grpc_tls_handshake_ok'}
    except Exception as exc:
        return {'status': 'critical', 'reason': f'grpc_tls_failed:{type(exc).__name__}'}


def check_tls_cert_expiry(cert_file, warn_days, crit_days, now):
    path = Path(cert_file)
    if not path.is_file():
        return {'status': 'critical', 'reason': 'tls_cert_missing'}
    try:
        completed = subprocess.run(
            ['openssl', 'x509', '-in', str(path), '-enddate', '-noout'],
            capture_output=True, text=True, timeout=10, check=True,
        )
        line = completed.stdout.strip()
        if '=' not in line:
            return {'status': 'critical', 'reason': 'tls_cert_unparseable'}
        raw_date = line.split('=', 1)[1].strip()
        expires = dt.datetime.strptime(raw_date, '%b %d %H:%M:%S %Y %Z').replace(tzinfo=dt.timezone.utc)
        days_left = (expires - now).total_seconds() / 86400.0
        if days_left < crit_days:
            return {'status': 'critical', 'reason': 'tls_cert_expiring_critical', 'daysLeft': round(days_left, 2)}
        if days_left < warn_days:
            return {'status': 'degraded', 'reason': 'tls_cert_expiring_warn', 'daysLeft': round(days_left, 2)}
        return {'status': 'ok', 'reason': 'tls_cert_valid', 'daysLeft': round(days_left, 2)}
    except Exception:
        return {'status': 'critical', 'reason': 'tls_cert_check_failed'}


def check_disks(paths, warn_pct, crit_pct, warn_mb, crit_mb):
    if not paths:
        return None
    overall = 'ok'
    reason = 'disk_ok'
    entries = []
    for raw in paths:
        target = Path(raw)
        if not target.exists():
            overall = 'critical'
            reason = 'disk_path_missing'
            entries.append({'path': str(target), 'error': 'missing'})
            continue
        usage = shutil.disk_usage(str(target))
        used = max(0, usage.total - usage.free)
        used_pct = 100 if usage.total <= 0 else min(100, round(used * 100.0 / usage.total))
        usable_mb = usage.free // (1024 * 1024)
        entries.append({'path': str(target), 'usedPercent': used_pct, 'usableMb': usable_mb})
        if used_pct >= crit_pct or usable_mb < crit_mb:
            overall = 'critical'
            reason = 'disk_space_critical'
        elif overall != 'critical' and (used_pct >= warn_pct or usable_mb < warn_mb):
            overall = 'degraded'
            reason = 'disk_space_warn'
    return {'status': overall, 'reason': reason, 'paths': entries}


def check_backup_schedule(state_dir, require_schedule, max_age_override, now):
    root = Path(state_dir)
    for marker in ('journal.json', 'dr-pending.json'):
        if (root / marker).exists():
            return {
                'status': 'critical',
                'reason': f'interrupted_maintenance:{marker}',
                'interruptedJournal': True,
                'failures': 0,
                'lastSuccessAt': '',
                'checkedAt': now.isoformat(),
            }

    schedule_path = root / 'schedule.json'
    if not schedule_path.exists():
        if require_schedule:
            return {
                'status': 'critical',
                'reason': 'backup_schedule_missing',
                'interruptedJournal': False,
                'failures': 0,
                'lastSuccessAt': '',
                'checkedAt': now.isoformat(),
            }
        return {
            'status': 'ok',
            'reason': 'backup_schedule_not_configured',
            'interruptedJournal': False,
            'failures': 0,
            'lastSuccessAt': '',
            'checkedAt': now.isoformat(),
        }

    try:
        if schedule_path.is_symlink():
            raise ValueError('symlink')
        data = json.loads(schedule_path.read_text(encoding='utf-8'))
        failures = int(data.get('failures') or 0)
        enabled = bool(data.get('enabled'))
        interval_min = int(data.get('intervalMinutes') or 1440)
        last_success = str(data.get('lastSuccessAt') or '')
        points = list(data.get('points') or [])
        backup_dir = Path(str(data.get('backupDirectory') or ''))
    except Exception:
        return {
            'status': 'critical',
            'reason': 'backup_schedule_unreadable',
            'interruptedJournal': False,
            'failures': 1,
            'lastSuccessAt': '',
            'checkedAt': now.isoformat(),
        }

    latest_point = ''
    if points:
        ordered = sorted(points, key=lambda p: (str(p.get('completedAt', '')), str(p.get('id', ''))))
        latest = ordered[-1]
        latest_point = str(latest.get('id', ''))
        manifest_path = backup_dir / latest_point / 'manifest.json'
        if not manifest_path.is_file() or sha256_file(manifest_path) != latest.get('manifestSha256'):
            return {
                'status': 'critical',
                'reason': 'backup_manifest_mismatch',
                'interruptedJournal': False,
                'failures': failures,
                'lastSuccessAt': last_success,
                'latestPoint': latest_point,
                'checkedAt': now.isoformat(),
            }

    if failures > 0:
        return {
            'status': 'critical',
            'reason': 'backup_consecutive_failures',
            'interruptedJournal': False,
            'failures': failures,
            'lastSuccessAt': last_success,
            'latestPoint': latest_point,
            'checkedAt': now.isoformat(),
        }

    if enabled and not last_success:
        return {
            'status': 'critical',
            'reason': 'backup_never_succeeded',
            'interruptedJournal': False,
            'failures': 0,
            'lastSuccessAt': '',
            'latestPoint': latest_point,
            'checkedAt': now.isoformat(),
        }

    if last_success:
        age_minutes = max(0, int((now - parse_utc(last_success)).total_seconds() // 60))
        allowed_age = max_age_override if max_age_override > 0 else (int(interval_min * 1.5) + 30)
        if age_minutes > allowed_age:
            return {
                'status': 'critical',
                'reason': 'backup_schedule_stale',
                'interruptedJournal': False,
                'failures': 0,
                'lastSuccessAt': last_success,
                'ageMinutes': age_minutes,
                'latestPoint': latest_point,
                'checkedAt': now.isoformat(),
            }

    return {
        'status': 'ok',
        'reason': 'backup_schedule_healthy',
        'interruptedJournal': False,
        'failures': 0,
        'lastSuccessAt': last_success,
        'latestPoint': latest_point,
        'checkedAt': now.isoformat(),
    }


def check_compose_services(compose_file, env_file, services, timeout=15):
    if not compose_file or not services:
        return None
    cmd = ['docker', 'compose']
    if env_file:
        cmd += ['--env-file', str(env_file)]
    cmd += ['-f', str(compose_file), 'ps', '--format', 'json']
    try:
        completed = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=True)
        raw = completed.stdout.strip()
        rows = []
        if raw.startswith('['):
            rows = json.loads(raw)
        elif raw:
            rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
    except Exception:
        return {'status': 'critical', 'reason': 'compose_ps_failed'}

    by_service = {str(r.get('Service', '')): r for r in rows}
    unhealthy = []
    for svc in services:
        entry = by_service.get(svc)
        if not entry or str(entry.get('State', '')).lower() != 'running':
            unhealthy.append(f'{svc}:stopped')
            continue
        health = str(entry.get('Health', '')).lower()
        if health and health != 'healthy':
            unhealthy.append(f'{svc}:{health}')
    if unhealthy:
        return {'status': 'critical', 'reason': 'compose_service_unhealthy', 'unhealthy': unhealthy}
    return {'status': 'ok', 'reason': 'compose_services_healthy', 'services': services}


def worst_status(checks):
    overall = 'ok'
    for check in checks.values():
        status = check.get('status', 'critical')
        if STATUS_RANK.get(status, 2) > STATUS_RANK[overall]:
            overall = status
    return overall


def build_prometheus(overall, checks, consecutive_failures, now_epoch):
    lines = [
        '# HELP alinksec_watchdog_overall External watchdog overall health (0=ok, 1=degraded, 2=critical)',
        '# TYPE alinksec_watchdog_overall gauge',
        f'alinksec_watchdog_overall {STATUS_RANK.get(overall, 2)}',
        '# HELP alinksec_watchdog_check_status External watchdog check status (0=ok, 1=degraded, 2=critical)',
        '# TYPE alinksec_watchdog_check_status gauge',
    ]
    for name, check in checks.items():
        safe = ''.join(ch if ch.isalnum() or ch == '_' else '_' for ch in name)
        lines.append(f'alinksec_watchdog_check_status{{check="{safe}"}} {STATUS_RANK.get(check.get("status"), 2)}')
    lines += [
        '# HELP alinksec_watchdog_consecutive_failures Consecutive failed watchdog evaluations',
        '# TYPE alinksec_watchdog_consecutive_failures gauge',
        f'alinksec_watchdog_consecutive_failures {int(consecutive_failures)}',
        '# HELP alinksec_watchdog_last_check_timestamp_seconds Unix timestamp of last watchdog check',
        '# TYPE alinksec_watchdog_last_check_timestamp_seconds gauge',
        f'alinksec_watchdog_last_check_timestamp_seconds {int(now_epoch)}',
    ]
    return '\n'.join(lines) + '\n'


def emit_syslog(overall, checks):
    if syslog is None:
        return
    priority = syslog.LOG_INFO if overall == 'ok' else (syslog.LOG_WARNING if overall == 'degraded' else syslog.LOG_ERR)
    summary = ', '.join(f'{k}={v.get("status")}({v.get("reason")})' for k, v in checks.items())
    syslog.openlog('alinksec-watchdog', syslog.LOG_PID, syslog.LOG_DAEMON)
    try:
        syslog.syslog(priority, f'overall={overall} {summary}')
    finally:
        syslog.closelog()


def send_webhook(url, event_kind, overall, checks, consecutive_failures, checked_at, timeout):
    failing = {k: v for k, v in checks.items() if v.get('status') != 'ok'}
    if event_kind == 'RESOLVED':
        headline = '[ALinkSec 外部看门狗恢复] 平台所有探针已恢复正常'
    else:
        detail = '; '.join(f'{k}={v.get("reason")}' for k, v in failing.items())
        headline = f'[ALinkSec 外部看门狗告警:{overall.upper()}] {detail}'
    payload = json.dumps({
        'msgtype': 'text',
        'text': {'content': headline},
        'alinksecWatchdog': {
            'event': event_kind,
            'overall': overall,
            'consecutiveFailures': consecutive_failures,
            'checkedAt': checked_at,
            'failingChecks': failing,
        },
    }, ensure_ascii=False)
    try:
        status, _ = http_request(
            url,
            method='POST',
            body=payload.encode('utf-8'),
            headers={'Content-Type': 'application/json; charset=utf-8'},
            timeout=timeout,
        )
        return (200 <= status < 300), ('' if 200 <= status < 300 else f'http_{status}')
    except Exception as exc:
        return False, f'webhook_error:{type(exc).__name__}'


def send_heartbeat(url, timeout):
    try:
        status, _ = http_request(url, method='GET', timeout=timeout)
        return (200 <= status < 300), ('' if 200 <= status < 300 else f'http_{status}')
    except Exception as exc:
        return False, f'heartbeat_error:{type(exc).__name__}'


def load_state(state_path):
    if not state_path.exists():
        return {
            'format': 1,
            'lastCheckedAt': '',
            'lastOverall': 'ok',
            'consecutiveFailures': 0,
            'activeIncident': False,
            'lastNotifiedStatus': 'ok',
            'lastNotifiedAtEpoch': 0,
            'lastHeartbeatAt': '',
            'lastChecks': {},
        }
    if state_path.is_symlink() or not state_path.is_file():
        raise WatchdogError('Watchdog state file is symbolic or invalid')
    return json.loads(state_path.read_text(encoding='utf-8'))


def run_check(args, now=None):
    now = now or utc_now()
    now_epoch = int(now.timestamp())
    state_dir = Path(args.state_dir)
    ensure_private_dir(state_dir)
    state_path = state_dir / 'watchdog-state.json'

    lock_handle = None
    if fcntl is not None:
        lock_file = state_dir / 'watchdog.lock'
        lock_handle = lock_file.open('a+', encoding='utf-8')
        if os.name == 'posix':
            lock_file.chmod(0o600)
        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)

    try:
        state = load_state(state_path)
        ops_token = read_secret_value(None, args.ops_health_token_file, 'ops-health-token')
        webhook_url = read_secret_value(args.webhook_url, args.webhook_url_file, 'webhook-url')
        heartbeat_url = read_secret_value(args.heartbeat_url, args.heartbeat_url_file, 'heartbeat-url')

        checks = {}
        if args.base_url:
            checks.update(check_platform_http(
                args.base_url,
                ca_cert=args.ca_cert,
                resolve_host=args.resolve_host,
                timeout=args.timeout,
                ops_token=ops_token,
            ))
        if args.grpc_target:
            checks['grpc_tls'] = check_grpc_tls(
                args.grpc_target, ca_cert=args.ca_cert, sni_host=args.sni_host, timeout=args.timeout
            )
        if args.tls_cert_file:
            checks['tls_cert'] = check_tls_cert_expiry(
                args.tls_cert_file, args.tls_warn_days, args.tls_crit_days, now
            )
        disk_res = check_disks(
            args.disk_path, args.disk_warn_percent, args.disk_crit_percent,
            args.disk_warn_min_free_mb, args.disk_crit_min_free_mb,
        )
        if disk_res is not None:
            checks['disk'] = disk_res
        if args.operations_state_dir:
            backup_res = check_backup_schedule(
                args.operations_state_dir, args.require_backup_schedule, args.backup_max_age_minutes, now
            )
            checks['backup'] = backup_res
            if args.write_backup_status_file:
                atomic_write_json(Path(args.write_backup_status_file), backup_res, mode=0o644)
        compose_res = check_compose_services(
            args.compose_file, args.env_file, args.compose_service, timeout=args.timeout
        )
        if compose_res is not None:
            checks['compose'] = compose_res

        if not checks:
            raise WatchdogError('At least one probe (--base-url, --disk-path, --operations-state-dir, etc.) is required')

        overall = worst_status(checks)
        failures = 0 if overall == 'ok' else int(state.get('consecutiveFailures', 0)) + 1
        active_incident = bool(state.get('activeIncident', False))
        last_notified_status = str(state.get('lastNotifiedStatus', 'ok'))
        last_notified_epoch = int(state.get('lastNotifiedAtEpoch', 0))

        notification_sent = ''
        notification_error = ''
        heartbeat_sent = False
        heartbeat_error = ''

        if overall != 'ok':
            should_alert = (
                failures >= args.fail_threshold
                and (
                    not active_incident
                    or STATUS_RANK[overall] > STATUS_RANK.get(last_notified_status, 0)
                    or (now_epoch - last_notified_epoch) >= args.repeat_seconds
                )
            )
            if should_alert and webhook_url:
                ok, err = send_webhook(
                    webhook_url, 'FIRING', overall, checks, failures, now.isoformat(), args.timeout
                )
                if ok:
                    notification_sent = 'FIRING'
                    active_incident = True
                    last_notified_status = overall
                    last_notified_epoch = now_epoch
                else:
                    notification_error = err
            elif should_alert:
                active_incident = True
                last_notified_status = overall
                last_notified_epoch = now_epoch
        else:
            if active_incident:
                if webhook_url:
                    ok, err = send_webhook(
                        webhook_url, 'RESOLVED', overall, checks, 0, now.isoformat(), args.timeout
                    )
                    if ok:
                        notification_sent = 'RESOLVED'
                        active_incident = False
                        last_notified_status = 'ok'
                        last_notified_epoch = 0
                    else:
                        notification_error = err
                else:
                    active_incident = False
                    last_notified_status = 'ok'
                    last_notified_epoch = 0

            if heartbeat_url:
                ok, err = send_heartbeat(heartbeat_url, args.timeout)
                if ok:
                    heartbeat_sent = True
                    state['lastHeartbeatAt'] = now.isoformat()
                else:
                    heartbeat_error = err

        state.update({
            'format': 1,
            'lastCheckedAt': now.isoformat(),
            'lastOverall': overall,
            'consecutiveFailures': failures,
            'activeIncident': active_incident,
            'lastNotifiedStatus': last_notified_status,
            'lastNotifiedAtEpoch': last_notified_epoch,
            'lastChecks': checks,
        })
        atomic_write_json(state_path, state, mode=0o600)

        if args.textfile_out:
            prom = build_prometheus(overall, checks, failures, now_epoch)
            atomic_write_text(Path(args.textfile_out), prom, mode=0o644)

        if args.syslog:
            emit_syslog(overall, checks)

        output = {
            'checkedAt': now.isoformat(),
            'overall': overall,
            'consecutiveFailures': failures,
            'activeIncident': active_incident,
            'notificationSent': notification_sent,
            'notificationError': notification_error,
            'heartbeatSent': heartbeat_sent,
            'heartbeatError': heartbeat_error,
            'checks': checks,
        }
        return STATUS_RANK[overall], output
    finally:
        if lock_handle is not None:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)
            lock_handle.close()


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state-dir', default='/var/lib/alinksec-watchdog',
                        help='Private directory for watchdog state (default: /var/lib/alinksec-watchdog)')
    sub = parser.add_subparsers(dest='command')
    sub.required = True

    sub.add_parser('status', help='Print last persisted watchdog state without running probes')

    chk = sub.add_parser('check', help='Run external probes, notify on state changes, and exit 0/1/2')
    chk.add_argument('--base-url', default='', help='Platform HTTPS/HTTP base URL, e.g. https://127.0.0.1:8443')
    chk.add_argument('--ca-cert', default='', help='Platform CA certificate PEM path')
    chk.add_argument('--resolve-host', default='', help='Override TCP target IP/host while preserving URL SNI/Host')
    chk.add_argument('--ops-health-token-file', default='', help='Optional 0600 file containing admin JWT for /api/ops/health')
    chk.add_argument('--grpc-target', default='', help='Optional host:port to verify gRPC TLS handshake')
    chk.add_argument('--sni-host', default='', help='Optional SNI hostname for --grpc-target')
    chk.add_argument('--tls-cert-file', default='', help='Optional PEM leaf cert to check expiry')
    chk.add_argument('--tls-warn-days', type=int, default=30)
    chk.add_argument('--tls-crit-days', type=int, default=7)
    chk.add_argument('--disk-path', action='append', default=[], help='Host path to check disk usage (repeatable)')
    chk.add_argument('--disk-warn-percent', type=int, default=85)
    chk.add_argument('--disk-crit-percent', type=int, default=95)
    chk.add_argument('--disk-warn-min-free-mb', type=int, default=512)
    chk.add_argument('--disk-crit-min-free-mb', type=int, default=128)
    chk.add_argument('--operations-state-dir', default='', help='Host state directory for operations/backup_schedule')
    chk.add_argument('--require-backup-schedule', action='store_true')
    chk.add_argument('--backup-max-age-minutes', type=int, default=0)
    chk.add_argument('--write-backup-status-file', default='', help='Atomically write backup summary JSON for server ingestion')
    chk.add_argument('--compose-file', default='')
    chk.add_argument('--env-file', default='')
    chk.add_argument('--compose-service', action='append', default=[], help='Docker Compose service expected running/healthy')
    chk.add_argument('--webhook-url', default='')
    chk.add_argument('--webhook-url-file', default='')
    chk.add_argument('--heartbeat-url', default='')
    chk.add_argument('--heartbeat-url-file', default='')
    chk.add_argument('--fail-threshold', type=int, default=1)
    chk.add_argument('--repeat-seconds', type=int, default=900)
    chk.add_argument('--timeout', type=int, default=10)
    chk.add_argument('--textfile-out', default='', help='Optional Prometheus textfile collector .prom path')
    chk.add_argument('--syslog', action='store_true')
    return parser


def main(argv=None):
    os.umask(0o077)
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == 'status':
        state = load_state(Path(args.state_dir) / 'watchdog-state.json')
        print(json.dumps(state, ensure_ascii=False))
        return 0
    code, result = run_check(args)
    print(json.dumps(result, ensure_ascii=False))
    return code


if __name__ == '__main__':
    try:
        sys.exit(main())
    except WatchdogError as err:
        print(str(err), file=sys.stderr)
        sys.exit(2)
    except Exception:
        print('Watchdog execution failed', file=sys.stderr)
        sys.exit(2)
