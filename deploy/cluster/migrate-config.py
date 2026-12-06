#!/usr/bin/env python3
"""Auditable offline-window cluster configuration migration, key rotation, and rollback tool.

Supports plan, apply, and rollback across shared PKI/JWT material, PostgreSQL cluster state,
and Redis configuration keys. Requires all cluster replicas to be stopped with zero active
node leases. Never deletes configuration_sha256 or .cluster-deployment-id, and preserves all
deployment identity, sessions, commands, inbox events, and host facts.
"""
import argparse
import contextlib
try:
    import fcntl
except ImportError:
    fcntl = None
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
import uuid


class MigrationError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise MigrationError(message)


def sha256_file(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def sync_dir(path):
    if hasattr(os, 'O_DIRECTORY'):
        fd = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def private_dir(path):
    require(not path.is_symlink(), 'State directory must not be a symlink')
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if hasattr(os, 'geteuid'):
        info = path.stat()
        require(info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0,
                'State directory must be owned by current user with mode 700')


def atomic_write_bytes(dest, data, mode=0o600):
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix='.migrate-', suffix='.tmp', dir=str(dest.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if hasattr(os, 'chmod'):
            os.chmod(str(tmp_path), mode)
        os.replace(str(tmp_path), str(dest))
        sync_dir(dest.parent)
    finally:
        if tmp_path.exists():
            tmp_path.unlink()


def atomic_write_json(path, obj):
    atomic_write_bytes(path, (json.dumps(obj, ensure_ascii=False, indent=2) + '\n').encode('utf-8'), mode=0o600)


def parse_env_file(path):
    env = {}
    if not path:
        return env
    p = Path(path)
    require(p.is_file() and not p.is_symlink(), 'Environment file missing or symbolic')
    if hasattr(os, 'geteuid'):
        require(p.stat().st_mode & 0o077 == 0, 'Environment file must have mode 600 or stricter')
    for raw in p.read_text(encoding='utf-8').splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if '=' not in line:
            continue
        key, val = line.split('=', 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
            val = val[1:-1]
        env[key] = val
    return env


def utc_now_iso():
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


class RespClient:
    """Minimal stdlib RESP2 client supporting redis:// and rediss://."""

    def __init__(self, uri, timeout=10, ca_file=None):
        self.uri = uri
        self.timeout = timeout
        self.ca_file = ca_file

    @contextlib.contextmanager
    def _connect(self):
        parsed = urllib.parse.urlparse(self.uri)
        require(parsed.scheme in ('redis', 'rediss') and parsed.hostname,
                'Invalid Redis URI scheme or host')
        host = parsed.hostname
        port = parsed.port or 6379
        db = 0
        if parsed.path and parsed.path.strip('/'):
            db_str = parsed.path.strip('/').split('/')[0]
            require(db_str.isdigit(), 'Invalid Redis DB index')
            db = int(db_str)
        raw_sock = socket.create_connection((host, port), timeout=self.timeout)
        sock = raw_sock
        try:
            if parsed.scheme == 'rediss':
                ctx = ssl.create_default_context(cafile=self.ca_file)
                sock = ctx.wrap_socket(raw_sock, server_hostname=host)
            reader = sock.makefile('rb')
            try:
                user = urllib.parse.unquote(parsed.username or '')
                password = urllib.parse.unquote(parsed.password or '')
                if password:
                    if user:
                        self._cmd(sock, reader, 'AUTH', user, password)
                    else:
                        self._cmd(sock, reader, 'AUTH', password)
                if db > 0:
                    self._cmd(sock, reader, 'SELECT', str(db))
                yield sock, reader
            finally:
                reader.close()
        finally:
            sock.close()

    def _read_resp(self, reader):
        line = reader.readline()
        require(bool(line), 'Unexpected EOF from Redis')
        prefix = chr(line[0])
        payload = line[1:].rstrip(b'\r\n')
        if prefix == '+':
            return payload.decode('utf-8')
        if prefix == '-':
            raise MigrationError('Redis command error')
        if prefix == ':':
            return int(payload)
        if prefix == '$':
            length = int(payload)
            if length == -1:
                return None
            data = reader.read(length)
            crlf = reader.read(2)
            require(len(data) == length and crlf == b'\r\n', 'Malformed Redis bulk response')
            return data.decode('utf-8')
        raise MigrationError('Unsupported Redis protocol response')

    def _cmd(self, sock, reader, *parts):
        chunks = [f'*{len(parts)}\r\n'.encode('ascii')]
        for part in parts:
            encoded = str(part).encode('utf-8')
            chunks.append(f'${len(encoded)}\r\n'.encode('ascii') + encoded + b'\r\n')
        sock.sendall(b''.join(chunks))
        return self._read_resp(reader)

    def get_config(self, deployment_id):
        key = f'alinksec:{deployment_id}:configuration'
        with self._connect() as (sock, reader):
            return self._cmd(sock, reader, 'GET', key)

    def set_config(self, deployment_id, sha256):
        key = f'alinksec:{deployment_id}:configuration'
        with self._connect() as (sock, reader):
            res = self._cmd(sock, reader, 'SET', key, sha256)
            require(res == 'OK', 'Failed to update Redis cluster configuration key')


class PgClient:
    """PostgreSQL access via psql subprocess; passes credentials strictly via env."""

    def __init__(self, host, port, database, user, password, timeout=30):
        require(all(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,62}', entry) for entry in (database, user)),
                'Invalid PostgreSQL user or database identifier')
        self.host = str(host)
        self.port = str(port)
        self.database = database
        self.user = user
        self.password = password
        self.timeout = timeout

    def run_sql(self, sql_text, variables=None, tuples_only=True):
        cmd = ['psql', '-X', '-v', 'ON_ERROR_STOP=1']
        if tuples_only:
            cmd += ['-At', '-F', '\t']
        cmd += ['-h', self.host, '-p', self.port, '-U', self.user, '--dbname', self.database]
        for k, v in (variables or {}).items():
            cmd += ['--set', f'{k}={v}']
        env = dict(os.environ)
        env['PGPASSWORD'] = self.password
        with tempfile.TemporaryFile() as stdin_file:
            stdin_file.write(sql_text.encode('utf-8'))
            stdin_file.seek(0)
            completed = subprocess.run(cmd, stdin=stdin_file, capture_output=True, text=True,
                                       timeout=self.timeout, env=env, check=False)
        if completed.returncode != 0:
            raise MigrationError('PostgreSQL migration query failed')
        return completed.stdout.strip()

    def read_state(self):
        out = self.run_sql('SELECT deployment_id, configuration_sha256 FROM public.t_cluster_state WHERE id = 1;')
        parts = out.split('\t')
        require(len(parts) == 2, 't_cluster_state row missing')
        return parts[0], parts[1]

    def active_nodes(self):
        out = self.run_sql(
            'SELECT node_id FROM public.t_cluster_node '
            'WHERE lease_until > (EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT '
            'ORDER BY node_id;')
        return [line for line in out.splitlines() if line.strip()]

    def fact_counts(self):
        sql = (
            'SELECT '
            '(SELECT count(*) FROM public.t_agent), '
            '(SELECT count(*) FROM public.t_command), '
            '(SELECT count(*) FROM public.t_cluster_session), '
            '(SELECT count(*) FROM public.t_cluster_ingress);'
        )
        parts = self.run_sql(sql).split('\t')
        require(len(parts) == 4, 'Failed to read cluster fact table counts')
        return {
            't_agent': int(parts[0]),
            't_command': int(parts[1]),
            't_cluster_session': int(parts[2]),
            't_cluster_ingress': int(parts[3]),
        }

    def commit_configuration(self, deployment_id, expected_old_sha, new_sha):
        sql = (
            'BEGIN;\n'
            'SELECT pg_advisory_xact_lock(7287105346218);\n'
            'DO $$\n'
            'DECLARE active_cnt BIGINT;\n'
            'BEGIN\n'
            '  SELECT COUNT(*) INTO active_cnt FROM public.t_cluster_node '
            '  WHERE lease_until > (EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT;\n'
            '  IF active_cnt > 0 THEN\n'
            "    RAISE EXCEPTION 'active_cluster_leases_present';\n"
            '  END IF;\n'
            'END $$;\n'
            'UPDATE public.t_cluster_state SET configuration_sha256 = :\x27new_sha\x27 '
            'WHERE id = 1 AND deployment_id = :\x27dep_id\x27 AND configuration_sha256 = :\x27old_sha\x27;\n'
            'DELETE FROM public.t_cluster_node '
            'WHERE lease_until <= (EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT;\n'
            'COMMIT;\n'
            'SELECT deployment_id, configuration_sha256 FROM public.t_cluster_state WHERE id = 1;\n'
        )
        out = self.run_sql(sql, variables={
            'dep_id': deployment_id,
            'old_sha': expected_old_sha,
            'new_sha': new_sha,
        })
        last_line = [line for line in out.splitlines() if '\t' in line][-1]
        dep, sha = last_line.split('\t', 1)
        require(dep == deployment_id and sha == new_sha,
                'PostgreSQL state hash did not match expected value after migration commit')


MANAGED_MATERIAL_FILES = (
    'certs/ca.crt',
    'certs/ca.key',
    'certs/ca-prev.crt',
    'certs/ca-next.crt',
    'certs/server.crt',
    'certs/server.key',
    'web-tls/server.crt',
    'web-tls/server.key',
    'jwt.secret',
    'jwt.secret.previous',
)


def _safe_shared_file(shared_dir, rel):
    target = shared_dir / rel
    if target.exists():
        require(not target.is_symlink() and target.is_file(), f'Managed file is symbolic or not regular: {rel}')
        try:
            target.resolve().relative_to(shared_dir.resolve())
        except ValueError as err:
            raise MigrationError(f'Managed file escapes shared dir: {rel}') from err
    return target


def snapshot_material(shared_dir, dest_dir):
    dest_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    manifest = {}
    for rel in MANAGED_MATERIAL_FILES:
        src = _safe_shared_file(shared_dir, rel)
        if src.exists():
            dst = dest_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            atomic_write_bytes(dst, src.read_bytes(), mode=0o600)
            manifest[rel] = {'exists': True, 'sha256': sha256_file(src)}
        else:
            manifest[rel] = {'exists': False, 'sha256': None}
    return manifest


def restore_material(shared_dir, src_dir, manifest):
    for rel, info in manifest.items():
        dst = _safe_shared_file(shared_dir, rel)
        if info.get('exists'):
            src = src_dir / rel
            require(src.is_file(), f'Rollback snapshot missing material file: {rel}')
            mode = 0o600 if rel.endswith('.key') or 'jwt.secret' in rel else 0o600
            atomic_write_bytes(dst, src.read_bytes(), mode=mode)
        else:
            if dst.exists():
                dst.unlink()
                sync_dir(dst.parent)


class ClusterMigrator:
    def __init__(self, args, pg_client=None, resp_factory=None, fingerprint_fn=None):
        self.args = args
        self.shared_dir = Path(args.shared_dir).resolve(strict=True)
        require(self.shared_dir.is_dir(), 'Shared directory is missing')
        marker = self.shared_dir / '.cluster-deployment-id'
        require(marker.is_file() and not marker.is_symlink(),
                'Cluster deployment marker .cluster-deployment-id is missing or symbolic')
        marker_id = marker.read_text(encoding='utf-8').strip()
        require(str(uuid.UUID(marker_id)) == marker_id, 'Invalid UUID in .cluster-deployment-id')
        if getattr(args, 'deployment_id', None):
            require(args.deployment_id == marker_id,
                    'CLI --deployment-id does not match .cluster-deployment-id')
        self.deployment_id = marker_id

        self.state_dir = Path(args.state_dir).absolute()
        private_dir(self.state_dir)
        self.lock_path = self.state_dir / 'migration.lock'
        self.history_path = self.state_dir / 'migration-history.jsonl'
        self.last_path = self.state_dir / 'last-migration.json'

        self.source_env = parse_env_file(getattr(args, 'env_file', None))
        self.target_env = parse_env_file(getattr(args, 'target_env_file', None)) if getattr(args, 'target_env_file', None) else dict(self.source_env)

        self.pg = pg_client or self._build_pg()
        self.resp_factory = resp_factory or (lambda uri: RespClient(uri, timeout=15, ca_file=getattr(args, 'redis_ca_file', None)))
        self.fingerprint_fn = fingerprint_fn or self._compute_authoritative_fingerprint

    def _env_val(self, env_dict, key, default=''):
        val = env_dict.get(key)
        if val is not None and val != '':
            return val
        return os.environ.get(key, default)

    def _build_pg(self):
        host = getattr(self.args, 'pg_host', None) or self._env_val(self.source_env, 'ALINKSEC_PG_HOST', self._env_val(self.source_env, 'PG_HOST', '127.0.0.1'))
        port = getattr(self.args, 'pg_port', None) or self._env_val(self.source_env, 'ALINKSEC_PG_PORT', self._env_val(self.source_env, 'PG_PORT', '5432'))
        db = getattr(self.args, 'pg_db', None) or 'alinksec'
        user = getattr(self.args, 'pg_user', None) or self._env_val(self.source_env, 'ALINKSEC_PG_USER', self._env_val(self.source_env, 'PG_USER', 'alinksec_app'))
        pw_env_name = getattr(self.args, 'pg_password_env', 'ALINKSEC_PG_PASSWORD')
        password = os.environ.get(pw_env_name) or self._env_val(self.source_env, 'ALINKSEC_PG_PASSWORD', self._env_val(self.source_env, 'PG_PASSWORD', ''))
        require(bool(password), 'PostgreSQL password is required via env file or --pg-password-env')
        return PgClient(host, port, db, user, password)

    def _redis_uri(self, use_target=False):
        if use_target and getattr(self.args, 'target_redis_uri', None):
            return self.args.target_redis_uri
        if getattr(self.args, 'redis_uri', None) and not use_target:
            return self.args.redis_uri
        env_src = self.target_env if use_target else self.source_env
        uri = self._env_val(env_src, 'ALINKSEC_CLUSTER_REDIS_URI', getattr(self.args, 'redis_uri', None) or '')
        require(bool(uri), 'Redis URI is required')
        return uri

    @contextlib.contextmanager
    def lock(self):
        with self.lock_path.open('a') as handle:
            if fcntl is not None:
                try:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError as error:
                    raise MigrationError('Another cluster migration holds migration.lock') from error
            yield

    def _compute_authoritative_fingerprint(self):
        env = dict(os.environ)
        env.update(self.target_env)
        env.update({
            'SPRING_PROFILES_ACTIVE': 'postgres',
            'ALINKSEC_CLUSTER_ENABLED': 'true',
            'ALINKSEC_CLUSTER_DEPLOYMENT_ID': self.deployment_id,
            'ALINKSEC_CLUSTER_NODE_ID': env.get('ALINKSEC_CLUSTER_NODE_ID') or 'migration-probe',
            'ALINKSEC_CLUSTER_SHARED_DIR': str(self.shared_dir),
            'ALINKSEC_CERT_DIR': str(self.shared_dir / 'certs'),
            'ALINKSEC_WEB_TLS_DIR': str(self.shared_dir / 'web-tls'),
            'ALINKSEC_LIBRARY_WORK_DIR': str(self.shared_dir / 'libraries'),
            'ALINKSEC_SIG_DIR': str(self.shared_dir / 'signature'),
            'ALINKSEC_PATCH_DIR': str(self.shared_dir / 'patch'),
            'ALINKSEC_UPGRADE_DIR': str(self.shared_dir / 'upgrade'),
            'PG_HOST': getattr(self.args, 'pg_host', None) or self._env_val(self.target_env, 'ALINKSEC_PG_HOST', self._env_val(self.target_env, 'PG_HOST', self.pg.host)),
            'PG_PORT': str(getattr(self.args, 'pg_port', None) or self._env_val(self.target_env, 'ALINKSEC_PG_PORT', self._env_val(self.target_env, 'PG_PORT', self.pg.port))),
            'PG_USER': getattr(self.args, 'pg_user', None) or self._env_val(self.target_env, 'ALINKSEC_PG_USER', self._env_val(self.target_env, 'PG_USER', self.pg.user)),
            'PG_PASSWORD': self.pg.password,
            'ALINKSEC_CLUSTER_REDIS_URI': self._redis_uri(use_target=True),
        })
        if getattr(self.args, 'target_redis_uri', None):
            env['ALINKSEC_CLUSTER_REDIS_URI'] = self.args.target_redis_uri
        if getattr(self.args, 'target_rabbit_uri', None):
            env['ALINKSEC_CLUSTER_RABBIT_URI'] = self.args.target_rabbit_uri
        if getattr(self.args, 'target_public_host', None):
            env['ALINKSEC_PUBLIC_HOST'] = self.args.target_public_host
            env['HOST_IP'] = self.args.target_public_host
        if getattr(self.args, 'target_tls_sans', None):
            env['ALINKSEC_SERVER_TLS_SANS'] = self.args.target_tls_sans

        if getattr(self.args, 'fingerprint_cmd', None):
            cmd = list(self.args.fingerprint_cmd)
        else:
            jar = getattr(self.args, 'jar', None)
            require(bool(jar) and Path(jar).is_file(), 'Server jar (--jar) is required to compute authoritative fingerprint')
            java_bin = getattr(self.args, 'java_bin', 'java')
            cmd = [
                java_bin, '-Xmx384m', '-XX:ActiveProcessorCount=1', '-jar', str(jar),
                '--server.port=0', '--alinksec.server.port=0',
                '--spring.main.web-application-type=none',
                '--spring.task.scheduling.enabled=false',
                '--alinksec.cluster.migration-action=print-fingerprint',
            ]
        completed = subprocess.run(cmd, capture_output=True, text=True, timeout=120, env=env, check=False)
        if completed.returncode != 0:
            raw_diag = (completed.stdout or '') + '\n' + (completed.stderr or '')
            codes = []
            for code in re.findall(r'\b(?:cluster|jwt)_[a-z0-9_]+\b', raw_diag):
                if code not in codes:
                    codes.append(code)
                if len(codes) >= 5:
                    break
            suffix = (': ' + ', '.join(codes)) if codes else ''
            raise MigrationError(f'Authoritative Java fingerprint verification failed (target config rejected{suffix})')
        for line in reversed(completed.stdout.splitlines()):
            if line.startswith('CLUSTER_FINGERPRINT_JSON:'):
                payload = json.loads(line.split(':', 1)[1])
                require(payload.get('deploymentId') == self.deployment_id,
                        'Fingerprint output deploymentId mismatch')
                sha = payload.get('configurationSha256', '')
                require(bool(re.fullmatch(r'[0-9a-f]{64}', sha)), 'Invalid fingerprint SHA-256 format')
                return sha
        raise MigrationError('Server fingerprint output missing CLUSTER_FINGERPRINT_JSON')

    def _append_history(self, entry):
        with self.history_path.open('a', encoding='utf-8') as stream:
            stream.write(json.dumps(entry, ensure_ascii=False) + '\n')
            stream.flush()
            os.fsync(stream.fileno())
        if hasattr(os, 'chmod'):
            os.chmod(str(self.history_path), 0o600)

    def plan(self):
        sql_dep, sql_sha = self.pg.read_state()
        require(sql_dep == self.deployment_id,
                'PostgreSQL t_cluster_state.deployment_id does not match .cluster-deployment-id')
        active = self.pg.active_nodes()
        redis_sha = self.resp_factory(self._redis_uri(use_target=False)).get_config(self.deployment_id)
        counts = self.pg.fact_counts()
        return {
            'deploymentId': self.deployment_id,
            'currentSqlSha256': sql_sha,
            'currentRedisSha256': redis_sha,
            'activeNodes': active,
            'readyForMigration': len(active) == 0 and (redis_sha is None or redis_sha == sql_sha),
            'factCounts': counts,
        }

    def _apply_material_changes(self):
        changes = []
        if getattr(self.args, 'rotate_jwt', False):
            jwt_file = _safe_shared_file(self.shared_dir, 'jwt.secret')
            require(jwt_file.is_file(), 'Cannot rotate jwt.secret when shared jwt.secret does not exist')
            prev_file = _safe_shared_file(self.shared_dir, 'jwt.secret.previous')
            old_secret = jwt_file.read_text(encoding='utf-8').strip()
            require(len(old_secret) >= 32, 'Existing jwt.secret is too short')
            new_secret = secrets.token_urlsafe(48)
            atomic_write_bytes(prev_file, (old_secret + '\n').encode('utf-8'), mode=0o600)
            atomic_write_bytes(jwt_file, (new_secret + '\n').encode('utf-8'), mode=0o600)
            changes.append('rotate-jwt')
        if getattr(self.args, 'finalize_jwt', False):
            prev_file = _safe_shared_file(self.shared_dir, 'jwt.secret.previous')
            if prev_file.exists():
                prev_file.unlink()
                sync_dir(prev_file.parent)
                changes.append('finalize-jwt')
        if getattr(self.args, 'stage_ca_prev', None):
            src = Path(self.args.stage_ca_prev)
            data = src.read_bytes()
            require(b'-----BEGIN CERTIFICATE-----' in data and len(data) <= 65_536, 'Invalid ca-prev PEM file')
            atomic_write_bytes(_safe_shared_file(self.shared_dir, 'certs/ca-prev.crt'), data, mode=0o600)
            changes.append('stage-ca-prev')
        if getattr(self.args, 'stage_ca_next', None):
            src = Path(self.args.stage_ca_next)
            data = src.read_bytes()
            require(b'-----BEGIN CERTIFICATE-----' in data and len(data) <= 65_536, 'Invalid ca-next PEM file')
            atomic_write_bytes(_safe_shared_file(self.shared_dir, 'certs/ca-next.crt'), data, mode=0o600)
            changes.append('stage-ca-next')
        if getattr(self.args, 'clear_ca_transition', False):
            for rel in ('certs/ca-prev.crt', 'certs/ca-next.crt'):
                f = _safe_shared_file(self.shared_dir, rel)
                if f.exists():
                    f.unlink()
                    sync_dir(f.parent)
            changes.append('clear-ca-transition')
        if getattr(self.args, 'replace_server_tls', None):
            cert_src, key_src = [Path(p) for p in self.args.replace_server_tls]
            cert_data, key_data = cert_src.read_bytes(), key_src.read_bytes()
            require(b'-----BEGIN CERTIFICATE-----' in cert_data and b'PRIVATE KEY-----' in key_data,
                    'Invalid replacement server TLS cert/key PEM')
            atomic_write_bytes(_safe_shared_file(self.shared_dir, 'certs/server.crt'), cert_data, mode=0o600)
            atomic_write_bytes(_safe_shared_file(self.shared_dir, 'web-tls/server.crt'), cert_data, mode=0o600)
            atomic_write_bytes(_safe_shared_file(self.shared_dir, 'certs/server.key'), key_data, mode=0o600)
            atomic_write_bytes(_safe_shared_file(self.shared_dir, 'web-tls/server.key'), key_data, mode=0o600)
            changes.append('replace-server-tls')
        return changes

    def apply(self):
        sql_dep, old_sha = self.pg.read_state()
        require(sql_dep == self.deployment_id,
                'PostgreSQL t_cluster_state.deployment_id does not match .cluster-deployment-id')
        active = self.pg.active_nodes()
        require(len(active) == 0,
                'All cluster replicas must be stopped with expired leases before migration')
        source_redis_uri = self._redis_uri(use_target=False)
        target_redis_uri = self._redis_uri(use_target=True)
        src_redis = self.resp_factory(source_redis_uri)
        current_redis_sha = src_redis.get_config(self.deployment_id)
        if not getattr(self.args, 'repair_redis_drift', False) and current_redis_sha is not None:
            require(current_redis_sha == old_sha,
                    'Redis configuration digest differs from PostgreSQL; pass --repair-redis-drift after inspection')

        pre_counts = self.pg.fact_counts()
        run_id = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime()) + '-' + uuid.uuid4().hex[:8]
        bundle_dir = self.state_dir / ('rollback-' + run_id)
        mat_dir = bundle_dir / 'material'
        material_manifest = snapshot_material(self.shared_dir, mat_dir)

        try:
            changes = self._apply_material_changes()
            new_sha = self.fingerprint_fn()
            self.pg.commit_configuration(self.deployment_id, old_sha, new_sha)
            try:
                tgt_redis = self.resp_factory(target_redis_uri)
                tgt_redis.set_config(self.deployment_id, new_sha)
            except BaseException:
                self.pg.commit_configuration(self.deployment_id, new_sha, old_sha)
                raise
        except BaseException:
            restore_material(self.shared_dir, mat_dir, material_manifest)
            raise

        post_counts = self.pg.fact_counts()
        require(post_counts == pre_counts, 'Cluster fact counts changed unexpectedly during migration')

        rollback_meta = {
            'format': 1,
            'runId': run_id,
            'createdAt': utc_now_iso(),
            'deploymentId': self.deployment_id,
            'oldSha256': old_sha,
            'newSha256': new_sha,
            'sourceRedisSha256': current_redis_sha,
            'changes': changes,
            'material': material_manifest,
            'factCounts': post_counts,
        }
        atomic_write_json(bundle_dir / 'rollback.json', rollback_meta)
        summary = {
            'action': 'apply',
            'runId': run_id,
            'completedAt': utc_now_iso(),
            'deploymentId': self.deployment_id,
            'oldSha256': old_sha,
            'newSha256': new_sha,
            'changes': changes,
            'factCounts': post_counts,
        }
        atomic_write_json(self.last_path, summary)
        self._append_history(summary)
        return summary

    def rollback(self):
        run_id = getattr(self.args, 'run_id', None)
        if not run_id:
            require(self.last_path.is_file(), 'No prior migration found to roll back')
            run_id = json.loads(self.last_path.read_text(encoding='utf-8'))['runId']
        require(bool(re.fullmatch(r'[A-Za-z0-9._-]+', run_id)), 'Invalid migration runId')
        bundle_dir = self.state_dir / ('rollback-' + run_id)
        meta_path = bundle_dir / 'rollback.json'
        require(meta_path.is_file(), f'Rollback metadata missing for runId {run_id}')
        meta = json.loads(meta_path.read_text(encoding='utf-8'))
        require(meta.get('deploymentId') == self.deployment_id, 'Rollback bundle belongs to another deploymentId')

        sql_dep, current_sql_sha = self.pg.read_state()
        require(sql_dep == self.deployment_id, 'PostgreSQL deployment_id mismatch')
        active = self.pg.active_nodes()
        require(len(active) == 0, 'All cluster replicas must be stopped with expired leases before rollback')
        pre_counts = self.pg.fact_counts()

        expected_current = meta['newSha256']
        if current_sql_sha != meta['oldSha256']:
            require(current_sql_sha == expected_current or getattr(self.args, 'force_sql_rollback', False),
                    'Current PostgreSQL configuration hash does not match rollback target; pass --force-sql-rollback after review')

        restore_material(self.shared_dir, bundle_dir / 'material', meta['material'])
        if current_sql_sha != meta['oldSha256']:
            self.pg.commit_configuration(self.deployment_id, current_sql_sha, meta['oldSha256'])
        self.resp_factory(self._redis_uri(use_target=False)).set_config(self.deployment_id, meta['oldSha256'])

        post_counts = self.pg.fact_counts()
        require(post_counts == pre_counts, 'Cluster fact counts changed unexpectedly during rollback')
        summary = {
            'action': 'rollback',
            'runId': run_id,
            'completedAt': utc_now_iso(),
            'deploymentId': self.deployment_id,
            'restoredSha256': meta['oldSha256'],
            'factCounts': post_counts,
        }
        self._append_history(summary)
        return summary


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--shared-dir', required=True)
    parser.add_argument('--deployment-id')
    parser.add_argument('--state-dir', default='.cluster-migration')
    parser.add_argument('--env-file')
    parser.add_argument('--target-env-file')
    parser.add_argument('--pg-host')
    parser.add_argument('--pg-port')
    parser.add_argument('--pg-db', default='alinksec')
    parser.add_argument('--pg-user')
    parser.add_argument('--pg-password-env', default='ALINKSEC_PG_PASSWORD')
    parser.add_argument('--redis-uri')
    parser.add_argument('--target-redis-uri')
    parser.add_argument('--target-rabbit-uri')
    parser.add_argument('--target-public-host')
    parser.add_argument('--target-tls-sans')
    parser.add_argument('--redis-ca-file')
    parser.add_argument('--jar')
    parser.add_argument('--java-bin', default='java')
    sub = parser.add_subparsers(dest='command', required=True)

    sub.add_parser('plan')

    apply_cmd = sub.add_parser('apply')
    apply_cmd.add_argument('--yes', action='store_true', required=True)
    apply_cmd.add_argument('--rotate-jwt', action='store_true')
    apply_cmd.add_argument('--finalize-jwt', action='store_true')
    apply_cmd.add_argument('--stage-ca-prev')
    apply_cmd.add_argument('--stage-ca-next')
    apply_cmd.add_argument('--clear-ca-transition', action='store_true')
    apply_cmd.add_argument('--replace-server-tls', nargs=2, metavar=('CERT', 'KEY'))
    apply_cmd.add_argument('--repair-redis-drift', action='store_true')

    rb_cmd = sub.add_parser('rollback')
    rb_cmd.add_argument('--yes', action='store_true', required=True)
    rb_cmd.add_argument('--run-id')
    rb_cmd.add_argument('--force-sql-rollback', action='store_true')
    return parser


def main(argv=None):
    os.umask(0o077)
    parser = build_parser()
    args = parser.parse_args(argv)
    migrator = ClusterMigrator(args)
    with migrator.lock():
        if args.command == 'plan':
            res = migrator.plan()
        elif args.command == 'apply':
            res = migrator.apply()
        else:
            res = migrator.rollback()
    print(json.dumps(res, ensure_ascii=False))


if __name__ == '__main__':
    try:
        main()
    except (MigrationError, OSError, ValueError, json.JSONDecodeError) as err:
        print(str(err) if isinstance(err, MigrationError) else 'Cluster migration failed with an invalid input or I/O error',
              file=sys.stderr)
        sys.exit(1)
