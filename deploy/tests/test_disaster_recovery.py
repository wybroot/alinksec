"""Unit and fault-injection tests for offline cold recovery and new-host DR."""
import argparse
from contextlib import closing
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sqlite3
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
spec_ops = importlib.util.spec_from_file_location('operations', Path(__file__).parents[1] / 'operations.py')
ops = importlib.util.module_from_spec(spec_ops)
spec_ops.loader.exec_module(ops)
sys.modules['operations'] = ops

spec_dr = importlib.util.spec_from_file_location('disaster_recovery', Path(__file__).parents[1] / 'disaster_recovery.py')
dr = importlib.util.module_from_spec(spec_dr)
spec_dr.loader.exec_module(dr)
assert dr.ops is ops


def create_sealed_snapshot(root, mode='sqlite', public_host='src.alinksec.test', db_value='before-disaster',
                           include_jwt=True, include_ca_key=True, include_ca_crt=True):
    snap = root / ('snapshot-' + mode)
    snap.mkdir(parents=True, exist_ok=True, mode=0o700)
    data_dir = root / ('stage-data-' + mode)
    tls_dir = root / ('stage-tls-' + mode)
    shutil.rmtree(str(data_dir), ignore_errors=True)
    shutil.rmtree(str(tls_dir), ignore_errors=True)
    (data_dir / 'certs').mkdir(parents=True, mode=0o700)
    tls_dir.mkdir(parents=True, mode=0o700)

    with closing(sqlite3.connect(str(data_dir / 'alinksec.db'))) as conn, conn:
        conn.execute('CREATE TABLE probe(value TEXT)')
        conn.execute('INSERT INTO probe VALUES (?)', (db_value,))
    if include_ca_crt:
        (data_dir / 'certs' / 'ca.crt').write_text('VALID-CA-' + db_value)
    if include_ca_key:
        (data_dir / 'certs' / 'ca.key').write_text('VALID-CA-KEY-' + db_value)
    (data_dir / 'certs' / 'server.crt').write_text('OLD-SERVER-CERT')
    (data_dir / 'certs' / 'server.key').write_text('OLD-SERVER-KEY')
    (data_dir / 'material.bin').write_text('custom-material-' + db_value)
    if include_jwt:
        (data_dir / 'jwt.secret').write_text('persisted-jwt-secret-value-at-least-32b')

    (tls_dir / 'server.crt').write_text('OLD-SERVER-CERT')
    (tls_dir / 'server.key').write_text('OLD-SERVER-KEY')

    with tarfile.open(str(snap / 'server-data.tar'), 'w:') as archive:
        archive.add(str(data_dir), arcname='.')
    with tarfile.open(str(snap / 'web-tls.tar'), 'w:') as archive:
        archive.add(str(tls_dir), arcname='.')

    if mode == 'postgres':
        (snap / 'database.dump').write_bytes(b'PGDMP' + db_value.encode('utf-8'))

    compose_doc = {'name': 'alinksec', 'services': {'server': {}, 'web': {}}}
    identity = {
        'project': 'alinksec',
        'mode': mode,
        'volumes': {'/app/data': 'alinksec_server-data', '/app/web-tls': 'alinksec_web-tls'},
        'runtime': {
            'server': {
                'image': 'sha256:source',
                'env': [
                    'ALINKSEC_PUBLIC_HOST=' + public_host,
                    'PG_PASSWORD=secret-never-leak',
                ],
            }
        },
        'engine': 'source-engine',
    }
    (snap / 'deployment.json').write_text(json.dumps({'identity': identity, 'compose': compose_doc}, indent=2))
    (snap / 'compose.yaml').write_text('services: {}\n')
    (snap / 'environment.env').write_text('ALINKSEC_BOOTSTRAP_ADMIN_PASSWORD=secret-never-leak\n')

    files = {}
    for entry in sorted(snap.iterdir()):
        files[entry.name] = {'size': entry.stat().st_size, 'sha256': ops.digest(entry)}
    manifest = {
        'format': 1,
        'mode': mode,
        'project': 'alinksec',
        'binding': ops.fingerprint(identity),
        'createdAt': '2026-12-05T12:00:00+00:00',
        'files': files,
    }
    ops.atomic_json(snap / 'manifest.json', manifest)
    shutil.rmtree(str(data_dir), ignore_errors=True)
    shutil.rmtree(str(tls_dir), ignore_errors=True)
    return snap


def reseal(path):
    manifest = json.loads((path / 'manifest.json').read_text())
    manifest['files'] = {
        name: {'size': (path / name).stat().st_size, 'sha256': ops.digest(path / name)}
        for name in manifest['files']
    }
    ops.atomic_json(path / 'manifest.json', manifest)


class DrFixture(dr.DisasterRecovery):
    def __init__(self, root, mode='sqlite', target_host='src.alinksec.test', pre_populated=False):
        root.mkdir(parents=True, exist_ok=True)
        self.root = root
        self.args = argparse.Namespace(timeout=5)
        self.project = 'dr-target'
        self.mode = mode
        self.target_public_host = target_host
        self.target_app_db_user = 'alinksec_app'
        self.engine = 'dr-target-engine'
        self.declared_volumes = {
            'server-data': self.project + '_server-data',
            'web-tls': self.project + '_web-tls',
        }
        if mode == 'postgres':
            self.declared_volumes['pg-data'] = self.project + '_pg-data'

        self.compose_file = root / 'compose.yaml'
        self.env_file = root / 'env'
        self.compose_file.write_text('services: {}\n')
        self.env_file.write_text('ALINKSEC_POSTGRES_APP_PASSWORD=super-secret-pg\n')
        self.env_file.chmod(0o600)

        self.state_dir = root / 'dr-state'
        ops.private_directory(self.state_dir)
        self.ops_journal_path = self.state_dir / 'pending.json'
        self.journal_path = self.state_dir / 'dr-pending.json'
        self.journal = None
        self.lock_path = root / 'dr.lock'

        self.data = root / 'vol-data'
        self.tls = root / 'vol-tls'
        self.existing_volumes = set()
        self.containers = {}
        self.helpers = {}
        self.events = []
        self.failures = {}
        self.foreign_writer = False
        self.migrated_runs = 0
        self.roles = {'alinksec'}
        self.pg_value = 'empty'

        self.config = {
            'name': self.project,
            'services': {'server': {}, 'web': {}},
        }
        if mode == 'postgres':
            self.config['services']['postgres'] = {}
            self.config['services']['victoriametrics'] = {}
            self.config['services']['migrate'] = {}

        if pre_populated:
            self.existing_volumes = set(self.declared_volumes.values())
            self.data.mkdir(parents=True, exist_ok=True)
            self.tls.mkdir(parents=True, exist_ok=True)
            self._init_containers(running=False)
            if mode == 'postgres':
                self.containers['postgres'] = self._mk_container('postgres', running=True)

    def _mk_container(self, service, running=False):
        mounts = []
        if service == 'server':
            mounts = [
                {'Destination': '/app/data', 'Type': 'volume', 'RW': True,
                 'Name': self.declared_volumes['server-data']},
                {'Destination': '/app/web-tls', 'Type': 'volume', 'RW': True,
                 'Name': self.declared_volumes['web-tls']},
            ]
        elif service == 'web':
            mounts = [
                {'Destination': '/etc/nginx/tls', 'Type': 'volume', 'RW': False,
                 'Name': self.declared_volumes['web-tls']},
            ]
        elif service == 'postgres':
            mounts = [
                {'Destination': '/var/lib/postgresql/data', 'Type': 'volume', 'RW': True,
                 'Name': self.declared_volumes['pg-data']},
            ]
        return {
            'Id': 'cid-' + service,
            'Image': 'sha256:target-' + service,
            'Mounts': mounts,
            'Config': {
                'Labels': {
                    'com.docker.compose.project': self.project,
                    'com.docker.compose.service': service,
                },
                'Env': ['POSTGRES_USER=alinksec', 'POSTGRES_DB=alinksec'],
            },
            'State': {'Running': running, 'Status': 'running' if running else 'exited', 'ExitCode': 0},
        }

    def _init_containers(self, running=False):
        for svc in ('server', 'web'):
            if svc not in self.containers:
                self.containers[svc] = self._mk_container(svc, running=running)
        self.existing_volumes.add(self.declared_volumes['server-data'])
        self.existing_volumes.add(self.declared_volumes['web-tls'])
        self.data.mkdir(parents=True, exist_ok=True)
        self.tls.mkdir(parents=True, exist_ok=True)

    def fault(self, key):
        count = self.failures.get(key, 0)
        if count > 0:
            self.failures[key] = count - 1
            raise ops.MaintenanceError('Injected fault: ' + key)

    def db_value(self):
        if self.mode == 'postgres':
            return self.pg_value
        with closing(sqlite3.connect(str(self.data / 'alinksec.db'))) as conn:
            return conn.execute('SELECT value FROM probe').fetchone()[0]

    def volume_exists(self, name):
        return name in self.existing_volumes

    def compose_run(self, *args, **kwargs):
        self.events.append(('compose',) + args)
        sub = args[0]
        if sub == 'ps':
            svc = args[-1]
            ops.require(svc in self.config['services'], 'no such service: ' + svc)
            return self.containers[svc]['Id'] if svc in self.containers else ''
        if sub == 'down':
            self.containers.clear()
            self.existing_volumes.clear()
            shutil.rmtree(str(self.data), ignore_errors=True)
            shutil.rmtree(str(self.tls), ignore_errors=True)
        elif sub == 'up' and '--no-start' in args:
            self._init_containers(running=False)
        elif sub == 'up':
            svc = args[-1]
            if svc == 'postgres':
                self.existing_volumes.add(self.declared_volumes['pg-data'])
                self.containers['postgres'] = self._mk_container('postgres', running=True)
            elif svc == 'victoriametrics':
                self.containers['victoriametrics'] = self._mk_container('victoriametrics', running=True)
            elif svc == 'server':
                self.fault('server-up')
                certs_dir = self.data / 'certs'
                certs_dir.mkdir(parents=True, exist_ok=True)
                if not (certs_dir / 'server.crt').exists():
                    (certs_dir / 'server.crt').write_text('REISSUED-FOR-' + self.target_public_host)
                    (certs_dir / 'server.key').write_text('REISSUED-KEY-' + self.target_public_host)
                self.tls.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(str(certs_dir / 'server.crt'), str(self.tls / 'server.crt'))
                shutil.copyfile(str(certs_dir / 'server.key'), str(self.tls / 'server.key'))
                self.containers['server']['State'].update(Running=True, Status='running')
            elif svc == 'web':
                ops.require((self.tls / 'server.crt').exists() and (self.tls / 'server.key').exists(),
                            'nginx requires published web-tls certificate')
                self.containers['web']['State'].update(Running=True, Status='running')
        elif sub == 'run' and args[-1] == 'migrate':
            self.fault('migrate')
            ops.require('alinksec_app' in self.roles, 'role missing')
            self.migrated_runs += 1
        return ''

    def docker(self, *args, source=None, destination=None):
        self.events.append(('docker',) + args)
        cmd = args[0]
        if cmd == 'stop':
            cid = args[-1]
            for svc, item in self.containers.items():
                if item['Id'] == cid:
                    item['State'].update(Running=False, Status='exited')
        elif cmd == 'inspect':
            target = args[1]
            if target in self.helpers:
                return json.dumps([self.helpers[target]])
            for item in self.containers.values():
                if item['Id'] == target:
                    return json.dumps([item])
            raise ops.MaintenanceError('Container not found: ' + target)
        elif cmd == 'volume' and args[1] == 'inspect':
            return json.dumps([{'Driver': 'local', 'Options': None} for _ in args[2:]])
        elif cmd == 'ps':
            flt = args[-1]
            if flt.startswith('name=^/'):
                name = flt[len('name=^/'):-1]
                return name if name in self.helpers else ''
            if flt.startswith('label=io.alinksec.dr.run='):
                rid = flt.split('=', 1)[1]
                return '\n'.join(h for h, info in self.helpers.items()
                                 if info['Config']['Labels'].get('io.alinksec.dr.run') == rid)
            cids = [item['Id'] for item in self.containers.values() if item['State']['Running']]
            if self.foreign_writer:
                cids.append('foreign-container-id')
            return '\n'.join(cids)
        elif cmd == 'create':
            name = args[args.index('--name') + 1]
            label = args[args.index('--label') + 1]
            run_id = label.split('=', 1)[1]
            script = args[-1]
            self.helpers[name] = {
                'Id': name,
                'Config': {'Labels': {'io.alinksec.dr.run': run_id}},
                'State': {'ExitCode': 0},
                'Script': script,
            }
            return name
        elif cmd == 'start' and args[:2] == ('start', '--attach'):
            helper_info = self.helpers[args[2]]
            script = helper_info['Script']
            if 'find /app/data /app/web-tls' in script:
                for folder in (self.data, self.tls):
                    if folder.exists():
                        for entry in folder.iterdir():
                            shutil.rmtree(str(entry)) if entry.is_dir() else entry.unlink()
            elif 'rm -f -- /app/data/certs/server.crt' in script:
                for path in (
                    self.data / 'certs' / 'server.crt',
                    self.data / 'certs' / 'server.key',
                    self.tls / 'server.crt',
                    self.tls / 'server.key',
                ):
                    if path.exists():
                        path.unlink()
        elif cmd == 'rm':
            self.helpers.pop(args[-1], None)
        elif cmd == 'cp' and args[-1] != '-':
            folder = self.data if args[-1].endswith(':/app/data') else self.tls
            with tarfile.open(fileobj=source, mode='r:') as archive:
                for member in archive:
                    dest = folder / member.name
                    if member.isdir():
                        dest.mkdir(parents=True, exist_ok=True)
                    else:
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        with archive.extractfile(member) as extracted:
                            dest.write_bytes(extracted.read())
            if args[-1].endswith(':/app/web-tls'):
                self.fault('restore-web-tls')
        elif cmd == 'cp':
            folder = self.data if ':/app/data/' in args[-2] else self.tls
            with tarfile.open(fileobj=destination, mode='w:') as archive:
                archive.add(str(folder), arcname='.')
        elif cmd == 'exec':
            joined = ' '.join(args)
            if 'https://127.0.0.1/api/ready' in joined:
                self.fault('ready')
                return json.dumps({'ready': True})
            if 'sha256sum /app/data/certs/ca.crt' in joined:
                digest = hashlib.sha256((self.data / 'certs' / 'ca.crt').read_bytes()).hexdigest()
                return digest + '  /app/data/certs/ca.crt\n'
            if 'sha256sum /app/data/jwt.secret' in joined:
                digest = hashlib.sha256((self.data / 'jwt.secret').read_bytes()).hexdigest()
                return digest + '  /app/data/jwt.secret\n'
            if 'test -s /app/data/certs/server.crt' in joined:
                ops.require((self.data / 'certs' / 'server.crt').exists() and (self.tls / 'server.crt').exists(),
                            'TLS not published yet')
                return ''
        return ''

    def pg(self, pg_id, *args, source=None, destination=None):
        self.events.append(('pg',) + args)
        cmd = args[0]
        if cmd == 'pg_restore' and '--list' in args:
            return ';     dbname: alinksec\n'
        if cmd == 'psql' and source is not None and 'CREATE ROLE' in source.read().decode('utf-8'):
            self.roles.add(self.target_app_db_user)
            return ''
        if cmd == 'dropdb':
            self.pg_value = None
            return ''
        if cmd == 'pg_restore':
            self.fault('pg-restore')
            payload = source.read()
            self.pg_value = payload[5:].decode('utf-8')
            return ''
        raise AssertionError(args)


class DisasterRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.mask = os.umask(0o077)
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()
        os.umask(self.mask)

    def test_inspect_snapshot_extracts_identity_and_rpo(self):
        snap = create_sealed_snapshot(self.root, mode='postgres', public_host='host-a.example.test')
        meta = dr.inspect_snapshot_metadata(snap)
        self.assertTrue(meta['verified'])
        self.assertEqual(meta['mode'], 'postgres')
        self.assertEqual(meta['sourcePublicHost'], 'host-a.example.test')
        self.assertTrue(meta['persistedJwtPresent'])
        self.assertEqual(len(meta['caSha256']), 64)
        self.assertGreaterEqual(meta['rpoSeconds'], 0)
        self.assertNotIn('secret-never-leak', json.dumps(meta))

    def test_inspect_snapshot_rejects_missing_ca_key_and_tampered_checksum(self):
        no_key = create_sealed_snapshot(self.root, mode='sqlite', include_ca_key=False)
        with self.assertRaisesRegex(ops.MaintenanceError, 'missing platform CA'):
            dr.inspect_snapshot_metadata(no_key)

        snap = create_sealed_snapshot(self.root / 'tamper', mode='sqlite')
        (snap / 'environment.env').write_text('CORRUPTED=1')
        with self.assertRaisesRegex(ops.MaintenanceError, 'checksum mismatch'):
            dr.inspect_snapshot_metadata(snap)

    def test_cold_restore_recovers_stopped_damaged_deployments_and_quarantines(self):
        for mode in ('sqlite', 'postgres'):
            with self.subTest(mode=mode):
                work = self.root / ('cold-' + mode)
                work.mkdir()
                snap = create_sealed_snapshot(work, mode=mode, db_value='golden-' + mode)
                runner = DrFixture(work, mode=mode, pre_populated=True)
                (runner.data / 'certs').mkdir(parents=True, exist_ok=True)
                (runner.data / 'certs' / 'ca.crt').write_text('CORRUPTED-CA')
                (runner.data / 'corrupt.db').write_text('broken')
                quarantine = work / 'quarantine'

                with runner.lock():
                    result = runner.cold_restore(snap, quarantine_dir=quarantine)

                self.assertEqual(result['completed'], 'cold-restore')
                self.assertEqual(runner.db_value(), 'golden-' + mode)
                self.assertEqual((runner.data / 'certs' / 'ca.crt').read_text(), 'VALID-CA-golden-' + mode)
                self.assertEqual((runner.data / 'material.bin').read_text(), 'custom-material-golden-' + mode)
                self.assertFalse((runner.data / 'corrupt.db').exists())
                self.assertTrue((quarantine / 'quarantine-server-data.tar').is_file())
                self.assertFalse(runner.journal_path.exists())
                self.assertTrue(runner.containers['server']['State']['Running'])
                self.assertTrue(runner.containers['web']['State']['Running'])
                if mode == 'postgres':
                    self.assertEqual(runner.migrated_runs, 1)

    def test_new_host_requires_clean_host_and_reissues_leaf_cert_on_ip_change(self):
        for mode in ('sqlite', 'postgres'):
            with self.subTest(mode=mode):
                work = self.root / ('newhost-' + mode)
                work.mkdir()
                snap = create_sealed_snapshot(work, mode=mode, public_host='10.0.0.10', db_value='dr-' + mode)

                existing = DrFixture(work / 'occupied', mode=mode, target_host='10.0.0.10', pre_populated=True)
                with existing.lock():
                    with self.assertRaisesRegex(ops.MaintenanceError, 'force-overwrite'):
                        existing.new_host_restore(snap)

                fresh = DrFixture(work / 'fresh', mode=mode, target_host='10.0.0.99', pre_populated=False)
                with fresh.lock():
                    with self.assertRaisesRegex(ops.MaintenanceError, 'reissue-server-cert'):
                        fresh.new_host_restore(snap, reissue_server_cert=False)

                with fresh.lock():
                    result = fresh.new_host_restore(snap, reissue_server_cert=True)

                self.assertEqual(result['completed'], 'new-host')
                self.assertTrue(result['reissuedServerCert'])
                self.assertTrue(result['persistedJwtPreserved'])
                self.assertEqual(fresh.db_value(), 'dr-' + mode)
                self.assertEqual((fresh.data / 'certs' / 'ca.crt').read_text(), 'VALID-CA-dr-' + mode)
                self.assertEqual((fresh.data / 'certs' / 'ca.key').read_text(), 'VALID-CA-KEY-dr-' + mode)
                self.assertEqual((fresh.data / 'certs' / 'server.crt').read_text(), 'REISSUED-FOR-10.0.0.99')
                self.assertEqual((fresh.tls / 'server.crt').read_text(), 'REISSUED-FOR-10.0.0.99')
                if mode == 'postgres':
                    self.assertIn('alinksec_app', fresh.roles)
                    self.assertEqual(fresh.migrated_runs, 1)

    def test_interrupted_recovery_stays_stopped_and_resume_completes(self):
        work = self.root / 'resume-pg'
        work.mkdir()
        snap = create_sealed_snapshot(work, mode='postgres', db_value='resumed-state')
        runner = DrFixture(work, mode='postgres', pre_populated=False)
        runner.failures['pg-restore'] = 1

        with runner.lock():
            with self.assertRaisesRegex(ops.MaintenanceError, 'Injected fault: pg-restore'):
                runner.new_host_restore(snap)

        self.assertTrue(runner.journal_path.is_file())
        self.assertFalse(runner.containers['server']['State']['Running'])
        self.assertFalse(runner.containers['web']['State']['Running'])

        with runner.lock():
            resumed = runner.resume()

        self.assertTrue(resumed['resumed'])
        self.assertEqual(runner.db_value(), 'resumed-state')
        self.assertFalse(runner.journal_path.exists())
        self.assertFalse(runner.helpers)
        self.assertTrue(runner.containers['server']['State']['Running'])
        self.assertTrue(runner.containers['web']['State']['Running'])

    def test_security_boundaries_foreign_writer_mode_mismatch_and_ops_lock(self):
        work = self.root / 'bounds'
        work.mkdir()
        pg_snap = create_sealed_snapshot(work, mode='postgres')
        sqlite_runner = DrFixture(work, mode='sqlite', pre_populated=True)

        with sqlite_runner.lock():
            with self.assertRaisesRegex(ops.MaintenanceError, 'cannot be restored to sqlite'):
                sqlite_runner.cold_restore(pg_snap)

        sqlite_runner.foreign_writer = True
        sql_snap = create_sealed_snapshot(work / 's', mode='sqlite')
        with sqlite_runner.lock():
            with self.assertRaisesRegex(ops.MaintenanceError, 'Another running container'):
                sqlite_runner.cold_restore(sql_snap)
        self.assertFalse(sqlite_runner.containers['server']['State']['Running'])

        sqlite_runner.foreign_writer = False
        sqlite_runner.ops_journal_path.write_text('{"format": 1}')
        with self.assertRaisesRegex(ops.MaintenanceError, 'operations.py recover'):
            with sqlite_runner.lock():
                self.fail('Should refuse when operations.py pending journal exists')


if __name__ == '__main__':
    unittest.main()
