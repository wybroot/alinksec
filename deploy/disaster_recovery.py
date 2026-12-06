#!/usr/bin/env python3
"""Offline cold recovery and new-host disaster recovery for single-node Compose deployments.

Python 3.10+, Docker Compose v2. Supports recovering an existing broken deployment when
services are down or damaged (cold-restore), bootstrapping a new Linux host from a sealed
snapshot (new-host), and resuming interrupted recoveries (resume). Preserves the platform CA
and persisted JWT secret while optionally reissuing the server leaf certificate for a new
HOST_IP/SAN. Does not convert SQLite <-> PostgreSQL or provide continuous WAL PITR.
"""
import argparse
import contextlib
import datetime
try:
    import fcntl
except ImportError:
    fcntl = None
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid

try:
    from . import operations as ops
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import operations as ops


def _parse_utc_iso(value):
    ops.require(isinstance(value, str) and value.strip(), 'Snapshot manifest missing createdAt')
    normalized = value.strip()
    if hasattr(datetime.datetime, 'fromisoformat'):
        if normalized.endswith('Z'):
            normalized = normalized[:-1] + '+00:00'
        parsed = datetime.datetime.fromisoformat(normalized)
    else:
        if normalized.endswith('Z'):
            normalized = normalized[:-1] + '+0000'
        elif re.search(r'[+-]\d{2}:\d{2}$', normalized):
            normalized = normalized[:-3] + normalized[-2:]
        fmt = '%Y-%m-%dT%H:%M:%S.%f%z' if '.' in normalized else '%Y-%m-%dT%H:%M:%S%z'
        parsed = datetime.datetime.strptime(normalized, fmt)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.astimezone(datetime.timezone.utc)


def _extract_env_value(env_entries, key):
    if isinstance(env_entries, dict):
        val = env_entries.get(key)
        return str(val).strip() if val is not None else ''
    prefix = key + '='
    for entry in env_entries or []:
        if isinstance(entry, str) and entry.startswith(prefix):
            return entry[len(prefix):].strip()
    return ''


def inspect_snapshot_metadata(path):
    """Verify snapshot integrity offline and extract sanitized identity and RPO metadata."""
    manifest = ops.verify_snapshot(path)
    ca_sha256 = ''
    has_ca_key = False
    server_cert_present = False
    jwt_sha256 = ''
    for archive, member, name in ops.archive_members(path / 'server-data.tar'):
        normalized = str(PurePosixPath(name))
        if normalized.startswith('./'):
            normalized = normalized[2:]
        if not member.isfile():
            continue
        if normalized == 'certs/ca.crt':
            with archive.extractfile(member) as stream:
                data = stream.read()
            ops.require(len(data) > 0, 'Snapshot certs/ca.crt is empty')
            ca_sha256 = hashlib.sha256(data).hexdigest()
        elif normalized == 'certs/ca.key':
            with archive.extractfile(member) as stream:
                data = stream.read()
            ops.require(len(data) > 0, 'Snapshot certs/ca.key is empty')
            has_ca_key = True
        elif normalized == 'certs/server.crt':
            server_cert_present = True
        elif normalized == 'jwt.secret':
            with archive.extractfile(member) as stream:
                data = stream.read()
            if len(data) > 0:
                jwt_sha256 = hashlib.sha256(data).hexdigest()
    ops.require(bool(ca_sha256) and has_ca_key, 'Snapshot is missing platform CA certificate or key')
    deployment_doc = json.loads((path / 'deployment.json').read_text())
    identity = deployment_doc.get('identity') or {}
    runtime = identity.get('runtime') or {}
    server_rt = runtime.get('server') or {}
    source_public_host = _extract_env_value(server_rt.get('env'), 'ALINKSEC_PUBLIC_HOST')
    created_dt = _parse_utc_iso(manifest['createdAt'])
    now_dt = datetime.datetime.now(datetime.timezone.utc)
    rpo_seconds = max(0, int((now_dt - created_dt).total_seconds()))
    return {
        'verified': True,
        'mode': manifest['mode'],
        'project': manifest['project'],
        'createdAt': manifest['createdAt'],
        'manifestSha256': ops.digest(path / 'manifest.json'),
        'caSha256': ca_sha256,
        'persistedJwtPresent': bool(jwt_sha256),
        'jwtSha256': jwt_sha256 or None,
        'serverCertPresent': server_cert_present,
        'sourcePublicHost': source_public_host or None,
        'rpoSeconds': rpo_seconds,
    }


class DisasterRecovery:
    """Coordinated cold-restore and new-host recovery runner using Docker Compose v2."""

    def __init__(self, args):
        self.args = args
        self.compose_file = Path(args.compose_file).absolute()
        self.env_file = Path(args.env_file).absolute()
        ops.require(self.compose_file.is_file() and self.env_file.is_file(),
                    'Compose and environment files are required')
        ops.require(self.env_file.stat().st_mode & 0o077 == 0,
                    'Environment file must have mode 600 or stricter')
        self.compose = ['docker', 'compose', '--env-file', str(self.env_file), '-f', str(self.compose_file)]
        self.config = json.loads(self.run_cmd(self.compose + ['config', '--format', 'json']))
        self.project = self.config['name']
        services = self.config.get('services') or {}
        ops.require('server' in services and 'web' in services, 'Both server and web services are required')
        self.mode = 'postgres' if 'postgres' in services else 'sqlite'
        server_env = (services['server'].get('environment') or {})
        self.target_public_host = _extract_env_value(server_env, 'ALINKSEC_PUBLIC_HOST')
        self.target_app_db_user = _extract_env_value(server_env, 'PG_USER') or 'alinksec_app'
        if self.mode == 'postgres':
            ops.require(bool(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,62}', self.target_app_db_user)),
                        'Unsupported target PostgreSQL application role')

        volumes_cfg = self.config.get('volumes') or {}
        required_vols = ['server-data', 'web-tls']
        if self.mode == 'postgres':
            required_vols.append('pg-data')
        self.declared_volumes = {}
        for key in required_vols:
            entry = volumes_cfg.get(key) or {}
            self.declared_volumes[key] = entry.get('name') or (self.project + '_' + key)

        engine_info = self.run_cmd(['docker', 'info', '--format', '{{.OSType}} {{.ID}}']).strip().split()
        ops.require(len(engine_info) == 2 and engine_info[0] == 'linux', 'A Linux Docker engine is required')
        self.engine = engine_info[1]

        self.state_dir = Path(args.state_dir).absolute()
        ops.private_directory(self.state_dir)
        self.ops_journal_path = self.state_dir / 'pending.json'
        self.journal_path = self.state_dir / 'dr-pending.json'
        self.journal = None

        lock_dir = Path('/tmp') / ('alinksec-maintenance-' + str(os.geteuid()))
        ops.private_directory(lock_dir)
        self.lock_path = lock_dir / (ops.fingerprint({
            'engine': self.engine,
            'volumes': sorted(self.declared_volumes.values()),
        }) + '.lock')

    def run_cmd(self, cmd, *, source=None, destination=None):
        return ops.run(cmd, source=source, destination=destination, timeout=self.args.timeout)

    def docker(self, *args, **kwargs):
        return self.run_cmd(['docker', *args], **kwargs)

    def compose_run(self, *args, **kwargs):
        return self.run_cmd(self.compose + list(args), **kwargs)

    def compose_ps_ids(self, service):
        if service not in (self.config.get('services') or {}):
            return []
        return self.compose_run('ps', '--all', '--quiet', service).split()

    def volume_exists(self, name):
        result = subprocess.run(['docker', 'volume', 'inspect', name],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=self.args.timeout, check=False)
        return result.returncode == 0

    def inspect_container(self, service):
        ids = self.compose_ps_ids(service)
        if not ids:
            return None
        ops.require(len(ids) == 1, f'Expected at most one {service} container, found {len(ids)}')
        item = json.loads(self.docker('inspect', ids[0]))[0]
        labels = item['Config'].get('Labels') or {}
        ops.require(labels.get('com.docker.compose.project') == self.project and
                    labels.get('com.docker.compose.service') == service,
                    f'{service} container labels do not match project')
        return item

    @contextlib.contextmanager
    def lock(self):
        with self.lock_path.open('a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise ops.MaintenanceError('Another maintenance or recovery operation holds the deployment lock') from error
            ops.require(not self.ops_journal_path.exists(),
                        'An interrupted operations.py journal exists in this state-dir; run operations.py recover --yes first')
            yield

    def record(self, **changes):
        self.journal.update(changes)
        ops.atomic_json(self.journal_path, self.journal)

    def finish(self):
        if self.journal_path.exists():
            self.journal_path.unlink()
            ops.sync_directory(self.state_dir)

    def stop_app_containers(self):
        for name in ('web', 'server'):
            item = self.inspect_container(name)
            if item is not None:
                self.docker('stop', '--time', '30', item['Id'])
                after = json.loads(self.docker('inspect', item['Id']))[0]['State']
                ops.require(not after['Running'], f'{name} did not stop')

    def stop_app_best_effort(self):
        for name in ('web', 'server'):
            try:
                item = self.inspect_container(name)
                if item is not None:
                    self.docker('stop', '--time', '15', item['Id'])
            except BaseException:
                pass

    def capture_quarantine(self, quarantine_dir):
        target = Path(quarantine_dir).absolute()
        ops.private_directory(target)
        warnings = []
        server = self.inspect_container('server')
        if server is None:
            return {'captured': False, 'warnings': ['no existing server container to quarantine']}
        for src, fname in (('/app/data/.', 'quarantine-server-data.tar'),
                           ('/app/web-tls/.', 'quarantine-web-tls.tar')):
            dest = target / fname
            try:
                with dest.open('wb') as stream:
                    self.docker('cp', '-a', server['Id'] + ':' + src, '-', destination=stream)
                    stream.flush()
                    os.fsync(stream.fileno())
            except BaseException:
                if dest.exists():
                    dest.unlink()
                warnings.append(f'failed to capture {src} cleanly (source may already be damaged)')
        return {'captured': True, 'directory': str(target), 'warnings': warnings}

    def resolve_and_validate_storage(self):
        server = self.inspect_container('server')
        web = self.inspect_container('web')
        ops.require(server is not None and web is not None, 'Both server and web containers must exist')
        mounts = {item['Destination']: item for item in server['Mounts']}
        ops.require(set(mounts) == {'/app/data', '/app/web-tls'} and
                    all(item['Type'] == 'volume' and item['RW'] for item in mounts.values()),
                    'Server must use exactly the two standard writable named volumes')
        web_mounts = {item['Destination']: item for item in web['Mounts']}
        ops.require(set(web_mounts) == {'/etc/nginx/tls'} and
                    web_mounts['/etc/nginx/tls']['Name'] == mounts['/app/web-tls']['Name'] and
                    not web_mounts['/etc/nginx/tls']['RW'],
                    'Web must mount the shared TLS volume read-only')
        vol_names = {mounts['/app/data']['Name'], mounts['/app/web-tls']['Name']}
        if self.mode == 'postgres':
            pg = self.inspect_container('postgres')
            if pg is not None:
                pg_rw = [item for item in pg['Mounts'] if item['RW']]
                ops.require(len(pg_rw) == 1 and pg_rw[0]['Type'] == 'volume' and
                            pg_rw[0]['Destination'] == '/var/lib/postgresql/data',
                            'PostgreSQL must use its standard named data volume')
                vol_names.add(pg_rw[0]['Name'])
        existing_vols = [name for name in sorted(vol_names) if self.volume_exists(name)]
        if existing_vols:
            inspected = json.loads(self.docker('volume', 'inspect', *existing_vols))
            ops.require(all(item['Driver'] == 'local' and not item.get('Options') for item in inspected),
                        'Only standard local Docker named volumes are supported')
        own_ids = set()
        for svc in ('server', 'web', 'postgres', 'victoriametrics'):
            for cid in self.compose_ps_ids(svc):
                own_ids.add(cid)
        for vname in sorted(vol_names):
            running_using = self.docker('ps', '--quiet', '--no-trunc', '--filter', f'volume={vname}').split()
            ops.require(set(running_using) <= own_ids,
                        f'Another running container is currently attached to volume {vname}')
        return server, mounts

    def _run_bounded_helper(self, server_image, mounts, run_id, command):
        helper = 'alinksec-dr-' + uuid.uuid4().hex
        self.record(helper=helper)
        args = ['create', '--name', helper, '--network=none', '--read-only', '--memory=64m',
                '--memory-swap=96m', '--cpus=1', '--pids-limit=32', '--cap-drop=ALL',
                '--cap-add=DAC_OVERRIDE', '--security-opt=no-new-privileges:true', '--user', '0:0',
                '--label', 'io.alinksec.dr.run=' + run_id]
        for target, mount in mounts.items():
            args += ['--mount', f"type=volume,source={mount['Name']},target={target}"]
        args += ['--entrypoint', '/bin/sh', server_image, '-c', command]
        self.docker(*args)
        self.docker('start', '--attach', helper)
        state = json.loads(self.docker('inspect', helper))[0]['State']
        ops.require(state['ExitCode'] == 0, 'Bounded DR volume helper failed')
        return helper

    def remove_helper(self):
        helper = self.journal.get('helper') if self.journal else None
        run_id = self.journal.get('runId') if self.journal else None
        if helper:
            ops.require(bool(re.fullmatch(r'alinksec-dr-[0-9a-f]{32}', helper)),
                        'Invalid DR helper container identity')
            ids = self.docker('ps', '--all', '--quiet', '--filter', 'name=^/' + helper + '$').split()
            if ids:
                item = json.loads(self.docker('inspect', helper))[0]
                labels = item['Config'].get('Labels') or {}
                ops.require(labels.get('io.alinksec.dr.run') == run_id,
                            'DR helper container belongs to another recovery run')
                self.docker('rm', '--force', helper)
            self.record(helper=None)
        if run_id:
            orphans = self.docker('ps', '--all', '--quiet', '--filter', 'label=io.alinksec.dr.run=' + run_id).split()
            for oid in orphans:
                self.docker('rm', '--force', oid)

    def restore_volumes(self, snapshot_path, reissue_server_cert):
        server, mounts = self.resolve_and_validate_storage()
        server_image = server['Image']
        run_id = self.journal['runId']
        self.record(phase='volumes', mutated=True)
        helper = self._run_bounded_helper(
            server_image, mounts, run_id,
            'find /app/data /app/web-tls -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +')
        for target, archive_name in (('/app/data', 'server-data.tar'), ('/app/web-tls', 'web-tls.tar')):
            with (snapshot_path / archive_name).open('rb') as stream:
                self.docker('cp', '-', helper + ':' + target, source=stream)
        self.remove_helper()
        if reissue_server_cert:
            self.record(phase='reissue-prep')
            self._run_bounded_helper(
                server_image, mounts, run_id,
                'rm -f -- /app/data/certs/server.crt /app/data/certs/server.key '
                '/app/web-tls/server.crt /app/web-tls/server.key')
            self.remove_helper()

    def pg(self, pg_id, *args, source=None, destination=None):
        return self.docker('exec', '-i', pg_id, '/bin/sh', '-c',
                           'export PGPASSWORD="$POSTGRES_PASSWORD"; exec "$@"', 'dr', args[0],
                           '--host=/var/run/postgresql', '--port=5432', '--no-password', *args[1:],
                           source=source, destination=destination)

    def pg_settings(self, pg_item):
        env = dict(entry.split('=', 1) for entry in pg_item['Config']['Env'] if '=' in entry)
        owner = env.get('POSTGRES_USER', 'postgres')
        database = env.get('POSTGRES_DB', 'postgres')
        ops.require(all(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,62}', entry) for entry in (owner, database))
                    and database not in ('postgres', 'template0', 'template1'),
                    'Unsupported PostgreSQL database or owner identity')
        return owner, database

    def restore_postgres(self, snapshot_path):
        self.record(phase='postgres-start')
        self.compose_run('up', '-d', '--no-build', '--no-deps', '--wait', 'postgres')
        pg_item = self.inspect_container('postgres')
        ops.require(pg_item is not None and pg_item['State']['Running'],
                    'PostgreSQL container must be running before DB restore')
        pg_rw = [item for item in pg_item['Mounts'] if item['RW']]
        ops.require(len(pg_rw) == 1 and pg_rw[0]['Type'] == 'volume' and
                    pg_rw[0]['Destination'] == '/var/lib/postgresql/data',
                    'PostgreSQL must use its standard named data volume')
        owner, database = self.pg_settings(pg_item)
        dump_path = snapshot_path / 'database.dump'
        with dump_path.open('rb') as stream:
            listing = self.pg(pg_item['Id'], 'pg_restore', '--list', source=stream)
        ops.require(re.findall(r'^;\s+dbname: (.+)$', listing, re.MULTILINE) == [database],
                    'PostgreSQL archive database identity does not match this deployment')

        self.record(phase='postgres-restore')
        create_role_sql = (
            "SELECT format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT "
            "NOREPLICATION NOBYPASSRLS', :'app_user') "
            "WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_user') \\gexec\n"
        )
        with tempfile.TemporaryFile() as sql_stream:
            sql_stream.write(create_role_sql.encode('utf-8'))
            sql_stream.seek(0)
            self.pg(pg_item['Id'], 'psql', '-X', '-v', 'ON_ERROR_STOP=1',
                    '-U', owner, '--dbname', 'postgres',
                    '--set', 'app_user=' + self.target_app_db_user,
                    source=sql_stream)
        self.pg(pg_item['Id'], 'dropdb', '-U', owner, '--if-exists', '--force', '--', database)
        with dump_path.open('rb') as stream:
            self.pg(pg_item['Id'], 'pg_restore', '-U', owner, '--exit-on-error',
                    '--create', '--dbname', 'postgres', source=stream)

        self.record(phase='postgres-migrate')
        self.compose_run('run', '--rm', '-T', '--no-deps', 'migrate')

    def wait_for_web_tls(self, server_id):
        deadline = time.monotonic() + self.args.timeout
        while True:
            try:
                self.docker('exec', server_id, '/bin/sh', '-c',
                            'test -s /app/data/certs/server.crt && test -s /app/data/certs/server.key '
                            '&& test -s /app/web-tls/server.crt && test -s /app/web-tls/server.key')
                return
            except ops.MaintenanceError:
                ops.require(time.monotonic() < deadline,
                            'Server did not publish web TLS certificate before timeout')
                time.sleep(1)

    def wait_for_ready(self, web_id):
        deadline = time.monotonic() + self.args.timeout
        while True:
            try:
                payload = json.loads(self.docker(
                    'exec', web_id, 'wget', '--no-check-certificate', '-T', '2', '-qO-',
                    'https://127.0.0.1/api/ready'))
                ops.require(isinstance(payload, dict) and payload.get('ready') is True,
                            'Application readiness endpoint rejected the request')
                return
            except (ops.MaintenanceError, ValueError):
                ops.require(time.monotonic() < deadline,
                            'Application did not become healthy before timeout')
                time.sleep(1)

    def verify_restored_identity(self, server_id, snapshot_meta):
        ca_hash = self.docker('exec', server_id, 'sha256sum', '/app/data/certs/ca.crt').split()[0]
        ops.require(ca_hash == snapshot_meta['caSha256'],
                    'Restored platform CA checksum does not match snapshot')
        jwt_hash = None
        if snapshot_meta['persistedJwtPresent']:
            jwt_hash = self.docker('exec', server_id, 'sha256sum', '/app/data/jwt.secret').split()[0]
            ops.require(jwt_hash == snapshot_meta['jwtSha256'],
                        'Restored persisted JWT secret checksum does not match snapshot')
        return {'caSha256': ca_hash, 'jwtSha256': jwt_hash}

    def start_and_verify(self, snapshot_meta):
        self.record(phase='starting')
        if self.mode == 'postgres':
            services = self.config.get('services') or {}
            if 'victoriametrics' in services:
                self.compose_run('up', '-d', '--no-build', '--no-deps', 'victoriametrics')
        self.compose_run('up', '-d', '--no-build', '--no-deps', 'server')
        server = self.inspect_container('server')
        ops.require(server is not None, 'Server container missing after startup')
        self.wait_for_web_tls(server['Id'])
        self.compose_run('up', '-d', '--no-build', '--no-deps', 'web')
        web = self.inspect_container('web')
        ops.require(web is not None, 'Web container missing after startup')
        self.wait_for_ready(web['Id'])
        identity_check = self.verify_restored_identity(server['Id'], snapshot_meta)
        return identity_check

    def _validate_compatibility(self, snapshot_path, reissue_server_cert):
        meta = inspect_snapshot_metadata(snapshot_path)
        ops.require(meta['mode'] == self.mode,
                    f"Snapshot mode {meta['mode']} cannot be restored to {self.mode} deployment")
        src_host = meta.get('sourcePublicHost') or ''
        if src_host and self.target_public_host and src_host.lower() != self.target_public_host.lower():
            ops.require(reissue_server_cert,
                        f'Snapshot ALINKSEC_PUBLIC_HOST ({src_host}) differs from target '
                        f'({self.target_public_host}); pass --reissue-server-cert')
        return meta

    def _ensure_new_host_empty(self, force_overwrite):
        existing_services = [svc for svc in ('server', 'web', 'postgres', 'victoriametrics', 'migrate')
                             if self.compose_ps_ids(svc)]
        existing_vols = [name for name in sorted(self.declared_volumes.values())
                         if self.volume_exists(name)]
        if existing_services or existing_vols:
            ops.require(force_overwrite,
                        'Target host already contains containers or named volumes; pass --force-overwrite or use cold-restore')
            self.compose_run('down', '-v', '--remove-orphans')

    def _execute_recovery(self, kind, snapshot_path, reissue_server_cert, snapshot_meta,
                          quarantine=None, resumed=False):
        started = time.monotonic()
        try:
            self.restore_volumes(snapshot_path, reissue_server_cert)
            if self.mode == 'postgres':
                self.restore_postgres(snapshot_path)
            identity_check = self.start_and_verify(snapshot_meta)
            self.finish()
        except BaseException as error:
            self.stop_app_best_effort()
            if isinstance(error, ops.MaintenanceError):
                raise
            raise ops.MaintenanceError('Disaster recovery operation failed; keep services stopped and run resume --yes') from error
        rto_seconds = max(0, int(round(time.monotonic() - started)))
        result = {
            'completed': kind,
            'resumed': resumed,
            'mode': self.mode,
            'project': self.project,
            'snapshot': str(snapshot_path),
            'caSha256': identity_check['caSha256'],
            'persistedJwtPreserved': bool(identity_check['jwtSha256']),
            'reissuedServerCert': bool(reissue_server_cert),
            'sourcePublicHost': snapshot_meta.get('sourcePublicHost'),
            'targetPublicHost': self.target_public_host or None,
            'rpoSeconds': snapshot_meta['rpoSeconds'],
            'rtoSeconds': rto_seconds,
        }
        if quarantine is not None:
            result['quarantine'] = quarantine
        return result

    def cold_restore(self, snapshot_path, reissue_server_cert=False, quarantine_dir=None):
        ops.require(not self.journal_path.exists(),
                    'An interrupted disaster recovery journal exists; run resume --yes first')
        meta = self._validate_compatibility(snapshot_path, reissue_server_cert)
        self.stop_app_containers()
        quarantine = self.capture_quarantine(quarantine_dir) if quarantine_dir else None
        self.compose_run('up', '--no-start', '--no-build', '--no-deps', 'server', 'web')
        self.journal = {
            'format': 1,
            'kind': 'cold-restore',
            'runId': uuid.uuid4().hex,
            'project': self.project,
            'mode': self.mode,
            'snapshot': str(snapshot_path),
            'manifestSha256': meta['manifestSha256'],
            'reissueServerCert': bool(reissue_server_cert),
            'phase': 'initialized',
            'mutated': False,
            'helper': None,
        }
        ops.atomic_json(self.journal_path, self.journal)
        return self._execute_recovery('cold-restore', snapshot_path, reissue_server_cert, meta,
                                      quarantine=quarantine)

    def new_host_restore(self, snapshot_path, reissue_server_cert=False, force_overwrite=False):
        ops.require(not self.journal_path.exists(),
                    'An interrupted disaster recovery journal exists; run resume --yes first')
        meta = self._validate_compatibility(snapshot_path, reissue_server_cert)
        self._ensure_new_host_empty(force_overwrite)
        self.compose_run('up', '--no-start', '--no-build', '--no-deps', 'server', 'web')
        self.journal = {
            'format': 1,
            'kind': 'new-host',
            'runId': uuid.uuid4().hex,
            'project': self.project,
            'mode': self.mode,
            'snapshot': str(snapshot_path),
            'manifestSha256': meta['manifestSha256'],
            'reissueServerCert': bool(reissue_server_cert),
            'phase': 'initialized',
            'mutated': False,
            'helper': None,
        }
        ops.atomic_json(self.journal_path, self.journal)
        return self._execute_recovery('new-host', snapshot_path, reissue_server_cert, meta)

    def resume(self):
        ops.require(self.journal_path.is_file(), 'No interrupted disaster recovery to resume')
        self.journal = json.loads(self.journal_path.read_text())
        ops.require(self.journal.get('format') == 1 and
                    self.journal.get('project') == self.project and
                    self.journal.get('mode') == self.mode,
                    'Recovery journal does not match this target deployment')
        snapshot_path = Path(self.journal['snapshot']).absolute()
        reissue_server_cert = bool(self.journal.get('reissueServerCert'))
        meta = self._validate_compatibility(snapshot_path, reissue_server_cert)
        ops.require(meta['manifestSha256'] == self.journal.get('manifestSha256'),
                    'Snapshot manifest checksum changed since the interrupted recovery began')
        self.stop_app_containers()
        self.remove_helper()
        self.compose_run('up', '--no-start', '--no-build', '--no-deps', 'server', 'web')
        return self._execute_recovery(self.journal.get('kind', 'resume'), snapshot_path,
                                      reissue_server_cert, meta, resumed=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compose-file', default='deploy/docker/docker-compose.lite.yml')
    parser.add_argument('--env-file', default='deploy/docker/.env.lite')
    parser.add_argument('--state-dir', default='.operations-dr')
    parser.add_argument('--timeout', type=int, default=180)
    commands = parser.add_subparsers(dest='command', required=True)

    inspect_cmd = commands.add_parser('inspect-snapshot')
    inspect_cmd.add_argument('snapshot', type=Path)

    cold_cmd = commands.add_parser('cold-restore')
    cold_cmd.add_argument('snapshot', type=Path)
    cold_cmd.add_argument('--yes', action='store_true', required=True)
    cold_cmd.add_argument('--reissue-server-cert', action='store_true')
    cold_cmd.add_argument('--quarantine-dir', type=Path)

    new_cmd = commands.add_parser('new-host')
    new_cmd.add_argument('snapshot', type=Path)
    new_cmd.add_argument('--yes', action='store_true', required=True)
    new_cmd.add_argument('--reissue-server-cert', action='store_true')
    new_cmd.add_argument('--force-overwrite', action='store_true')

    resume_cmd = commands.add_parser('resume')
    resume_cmd.add_argument('--yes', action='store_true', required=True)

    args = parser.parse_args(argv)
    ops.require(sys.platform == 'linux' and fcntl is not None,
                'Run disaster recovery on a Linux Docker host with Python 3.10+')
    ops.require(1 <= args.timeout <= 3600, 'Timeout must be between 1 and 3600 seconds')
    os.umask(0o077)
    if args.command == 'inspect-snapshot':
        result = inspect_snapshot_metadata(args.snapshot.absolute())
        print(json.dumps(result, ensure_ascii=False))
        return
    runner = DisasterRecovery(args)
    with runner.lock():
        if args.command == 'cold-restore':
            result = runner.cold_restore(
                args.snapshot.absolute(),
                reissue_server_cert=args.reissue_server_cert,
                quarantine_dir=args.quarantine_dir)
        elif args.command == 'new-host':
            result = runner.new_host_restore(
                args.snapshot.absolute(),
                reissue_server_cert=args.reissue_server_cert,
                force_overwrite=args.force_overwrite)
        else:
            result = runner.resume()
        print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    def _interrupted(signum, _frame):
        raise ops.MaintenanceError(f'Interrupted by signal {signum}')
    for _sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(_sig, _interrupted)
    try:
        main()
    except (ops.MaintenanceError, OSError, ValueError, KeyError, TypeError, sqlite3.Error, tarfile.TarError) as error:
        print(str(error) if isinstance(error, ops.MaintenanceError) else 'Invalid or inaccessible disaster recovery input',
              file=sys.stderr)
        sys.exit(1)
