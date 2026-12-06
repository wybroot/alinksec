"""Unit and fault-injection tests for auditable cluster config migration and rollback."""
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
import uuid

spec = importlib.util.spec_from_file_location('migrate_config', Path(__file__).resolve().parents[1] / 'cluster/migrate-config.py')
mc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mc)


class FakePg:
    def __init__(self, deployment_id, initial_sha):
        self.deployment_id = deployment_id
        self.sha = initial_sha
        self.active = []
        self.counts = {
            't_agent': 4,
            't_command': 12,
            't_cluster_session': 4,
            't_cluster_ingress': 19,
        }
        self.fail_on_commit = False

    def read_state(self):
        return self.deployment_id, self.sha

    def active_nodes(self):
        return list(self.active)

    def fact_counts(self):
        return dict(self.counts)

    def commit_configuration(self, deployment_id, expected_old_sha, new_sha):
        mc.require(deployment_id == self.deployment_id, 'deployment mismatch')
        mc.require(len(self.active) == 0, 'active leases present')
        mc.require(self.sha == expected_old_sha, 'stale old sha')
        if self.fail_on_commit:
            raise mc.MigrationError('Simulated SQL commit failure')
        self.sha = new_sha


class FakeResp:
    def __init__(self, store):
        self.store = store
        self.fail_set = False

    def get_config(self, deployment_id):
        return self.store.get(f'alinksec:{deployment_id}:configuration')

    def set_config(self, deployment_id, sha256):
        if self.fail_set:
            raise mc.MigrationError('Simulated Redis write failure')
        self.store[f'alinksec:{deployment_id}:configuration'] = sha256


class ClusterMigrateTests(unittest.TestCase):
    def setUp(self):
        self.mask = os.umask(0o077)
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.shared = self.root / 'shared'
        for d in ('certs', 'web-tls', 'libraries', 'signature', 'patch', 'upgrade'):
            (self.shared / d).mkdir(parents=True, mode=0o700)
        self.deployment_id = str(uuid.uuid4())
        (self.shared / '.cluster-deployment-id').write_text(self.deployment_id + '\n')
        (self.shared / 'certs' / 'ca.crt').write_text('-----BEGIN CERTIFICATE-----\nCA1\n-----END CERTIFICATE-----\n')
        (self.shared / 'certs' / 'ca.key').write_text('-----BEGIN PRIVATE KEY-----\nCAKEY1\n-----END PRIVATE KEY-----\n')
        (self.shared / 'certs' / 'server.crt').write_text('-----BEGIN CERTIFICATE-----\nSRV1\n-----END CERTIFICATE-----\n')
        (self.shared / 'certs' / 'server.key').write_text('-----BEGIN PRIVATE KEY-----\nSRVKEY1\n-----END PRIVATE KEY-----\n')
        (self.shared / 'web-tls' / 'server.crt').write_text('-----BEGIN CERTIFICATE-----\nSRV1\n-----END CERTIFICATE-----\n')
        (self.shared / 'web-tls' / 'server.key').write_text('-----BEGIN PRIVATE KEY-----\nSRVKEY1\n-----END PRIVATE KEY-----\n')
        (self.shared / 'jwt.secret').write_text('initial-jwt-secret-0123456789abcdef0123456789\n')

        self.env_file = self.root / 'cluster.env'
        self.env_file.write_text(
            'ALINKSEC_PG_PASSWORD=secret-pg-password-never-leak\n'
            'ALINKSEC_CLUSTER_REDIS_URI=redis://default:secret-redis-password@127.0.0.1:6379/0\n'
        )
        self.env_file.chmod(0o600)
        self.state_dir = self.root / 'state'

        self.old_sha = self._hash_material()
        self.pg = FakePg(self.deployment_id, self.old_sha)
        self.redis_store = {f'alinksec:{self.deployment_id}:configuration': self.old_sha}
        self.resp = FakeResp(self.redis_store)

    def tearDown(self):
        self.temp.cleanup()
        os.umask(self.mask)

    def _hash_material(self):
        import hashlib
        h = hashlib.sha256()
        for rel in mc.MANAGED_MATERIAL_FILES:
            p = self.shared / rel
            if p.exists():
                h.update(rel.encode('utf-8'))
                h.update(p.read_bytes())
        return h.hexdigest()

    def _make_migrator(self, **extra_args):
        defaults = {
            'shared_dir': str(self.shared),
            'deployment_id': self.deployment_id,
            'state_dir': str(self.state_dir),
            'env_file': str(self.env_file),
            'target_env_file': None,
            'pg_host': '127.0.0.1',
            'pg_port': '5432',
            'pg_db': 'alinksec',
            'pg_user': 'alinksec_app',
            'pg_password_env': 'ALINKSEC_PG_PASSWORD',
            'redis_uri': None,
            'target_redis_uri': None,
            'target_rabbit_uri': None,
            'target_public_host': None,
            'target_tls_sans': None,
            'redis_ca_file': None,
            'jar': None,
            'java_bin': 'java',
            'rotate_jwt': False,
            'finalize_jwt': False,
            'stage_ca_prev': None,
            'stage_ca_next': None,
            'clear_ca_transition': False,
            'replace_server_tls': None,
            'repair_redis_drift': False,
            'run_id': None,
            'force_sql_rollback': False,
        }
        defaults.update(extra_args)
        args = type('Args', (), defaults)()
        return mc.ClusterMigrator(
            args,
            pg_client=self.pg,
            resp_factory=lambda _uri: self.resp,
            fingerprint_fn=self._hash_material,
        )

    def test_refuses_active_leases_missing_marker_and_redis_drift(self):
        self.pg.active = ['node-a']
        migrator = self._make_migrator(rotate_jwt=True)
        with migrator.lock():
            with self.assertRaisesRegex(mc.MigrationError, 'stopped with expired leases'):
                migrator.apply()
        self.assertFalse((self.shared / 'jwt.secret.previous').exists())

        self.pg.active = []
        self.redis_store[f'alinksec:{self.deployment_id}:configuration'] = '0' * 64
        with migrator.lock():
            with self.assertRaisesRegex(mc.MigrationError, 'differs'):
                migrator.apply()

        (self.shared / '.cluster-deployment-id').unlink()
        with self.assertRaisesRegex(mc.MigrationError, 'missing'):
            self._make_migrator()

    def test_rotate_jwt_finalize_and_rollback_preserve_facts_and_restore_files(self):
        m_apply = self._make_migrator(rotate_jwt=True)
        with m_apply.lock():
            summary = m_apply.apply()

        self.assertNotEqual(summary['oldSha256'], summary['newSha256'])
        self.assertTrue((self.shared / 'jwt.secret.previous').is_file())
        self.assertEqual(
            (self.shared / 'jwt.secret.previous').read_text().strip(),
            'initial-jwt-secret-0123456789abcdef0123456789',
        )
        if os.name != 'nt':
            self.assertEqual(stat.S_IMODE((self.shared / 'jwt.secret').stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((self.shared / 'jwt.secret.previous').stat().st_mode), 0o600)
        self.assertEqual(self.pg.sha, summary['newSha256'])
        self.assertEqual(self.redis_store[f'alinksec:{self.deployment_id}:configuration'], summary['newSha256'])
        self.assertEqual(self.pg.counts['t_command'], 12)
        self.assertEqual(self.pg.counts['t_cluster_ingress'], 19)

        # History never leaks secret values.
        hist_text = (self.state_dir / 'migration-history.jsonl').read_text()
        self.assertNotIn('secret-pg-password-never-leak', hist_text)
        self.assertNotIn('initial-jwt-secret', hist_text)

        # Rollback while a replica is still active must fail.
        self.pg.active = ['node-b']
        m_rb = self._make_migrator(run_id=summary['runId'])
        with m_rb.lock():
            with self.assertRaisesRegex(mc.MigrationError, 'stopped'):
                m_rb.rollback()

        self.pg.active = []
        with m_rb.lock():
            rb = m_rb.rollback()
        self.assertEqual(rb['restoredSha256'], self.old_sha)
        self.assertFalse((self.shared / 'jwt.secret.previous').exists())
        self.assertEqual(
            (self.shared / 'jwt.secret').read_text().strip(),
            'initial-jwt-secret-0123456789abcdef0123456789',
        )
        self.assertEqual(self.pg.sha, self.old_sha)
        self.assertEqual(self.redis_store[f'alinksec:{self.deployment_id}:configuration'], self.old_sha)

    def test_stage_ca_replace_tls_and_auto_restore_on_failure(self):
        ca_next = self.root / 'ca-next.crt'
        ca_next.write_text('-----BEGIN CERTIFICATE-----\nCANEXT\n-----END CERTIFICATE-----\n')
        new_crt = self.root / 'new-srv.crt'
        new_key = self.root / 'new-srv.key'
        new_crt.write_text('-----BEGIN CERTIFICATE-----\nSRV2\n-----END CERTIFICATE-----\n')
        new_key.write_text('-----BEGIN PRIVATE KEY-----\nSRVKEY2\n-----END PRIVATE KEY-----\n')

        # Simulate fingerprint or SQL failure -> material automatically rolled back.
        self.pg.fail_on_commit = True
        m_fail = self._make_migrator(stage_ca_next=str(ca_next), replace_server_tls=[str(new_crt), str(new_key)])
        with m_fail.lock():
            with self.assertRaisesRegex(mc.MigrationError, 'Simulated SQL commit failure'):
                m_fail.apply()
        self.assertFalse((self.shared / 'certs' / 'ca-next.crt').exists())
        self.assertIn('SRV1', (self.shared / 'certs' / 'server.crt').read_text())
        self.assertEqual(self.pg.sha, self.old_sha)

        # Simulate Redis write failure -> both SQL and material rolled back cleanly.
        self.pg.fail_on_commit = False
        self.resp.fail_set = True
        with m_fail.lock():
            with self.assertRaisesRegex(mc.MigrationError, 'Simulated Redis write failure'):
                m_fail.apply()
        self.assertEqual(self.pg.sha, self.old_sha)
        self.assertEqual(self.redis_store[f'alinksec:{self.deployment_id}:configuration'], self.old_sha)
        self.assertIn('SRV1', (self.shared / 'web-tls' / 'server.crt').read_text())

        # Now succeed cleanly and verify synced web-tls + ca-next.
        self.resp.fail_set = False
        with m_fail.lock():
            ok_summary = m_fail.apply()
        self.assertIn('stage-ca-next', ok_summary['changes'])
        self.assertIn('replace-server-tls', ok_summary['changes'])
        self.assertTrue((self.shared / 'certs' / 'ca-next.crt').is_file())
        self.assertEqual(
            (self.shared / 'certs' / 'server.crt').read_bytes(),
            (self.shared / 'web-tls' / 'server.crt').read_bytes(),
        )


if __name__ == '__main__':
    unittest.main()
