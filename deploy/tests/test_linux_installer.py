"""Exercise install.sh in a temporary filesystem with a recording Agent and systemctl."""
import os
from pathlib import Path
import platform
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'agent/install.sh'
SERVER = 'console.example:9443'


@unittest.skipUnless(platform.system() == 'Linux', 'Linux installer')
class LinuxInstallerTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.work = self.root / 'work'
        self.bin = self.root / 'bin/alinksec-agent'
        self.bin.parent.mkdir()
        self.pending = self.work / '.install-pending'
        self.calls = self.root / 'calls'
        self.systemd = self.root / 'systemd'
        self.systemd.mkdir()
        self.unit = self.root / 'unit'
        # Never install to the machine running this test.
        source = SCRIPT.read_text()
        for original, replacement in [
            ('/usr/local/bin/alinksec-agent', self.bin),
            ('/var/lib/alinksec-agent', self.work),
            ('/etc/systemd/system/alinksec-agent.service', self.unit),
            ('/run/systemd/system', self.systemd),
            ('EUID == 0', f'EUID == {os.geteuid()}'),
            ('== 0:700', f'== {os.geteuid()}:700'),
        ]:
            self.assertIn(original, source)
            source = source.replace(original, str(replacement))
        self.script = self.root / 'install.sh'
        self.script.write_text(source)
        (self.root / 'architecture').write_text(platform.machine())
        (self.root / 'alinksec-ca.crt').write_text('test CA')
        (self.root / 'alinksec-agent.service').write_text('test unit')
        (self.root / 'alinksec-agent').write_text(r'''#!/bin/bash
set -eu
read -r ticket
[[ ${#ticket} == 48 ]]
echo "agent $*" >> calls
mkdir -p work/certs
echo cfg > work/agent.yml
[[ ! -e reject ]]
for file in state.yml certs/client.crt certs/client.key certs/ca.crt; do
  echo test > "work/$file"
done
''')
        ctl = self.root / 'bin/systemctl'
        ctl.write_text(r'''#!/bin/bash
[[ $1 != cat ]] || exit 1
echo "$*" >> calls
[[ $* != *--now* && ! -e "fail-$1" ]]
''')
        ctl.chmod(0o755)
        (self.root / 'bin/sleep').symlink_to('/usr/bin/true')

    def install(self, success=True, server=SERVER, ticket='INSTALL-' + 'A' * 40):
        result = subprocess.run([os.environ.get('ALINKSEC_TEST_BASH', 'bash'), self.script, server],
                                input=ticket + '\n', text=True, capture_output=True,
                                env={'PATH': str(self.bin.parent) + ':/usr/bin:/bin'}, timeout=10)
        self.assertEqual(result.returncode == 0, success, result.stderr)
        self.assertNotIn('unbound variable', result.stderr)
        self.assertNotIn('INSTALL-', result.stderr + result.stdout)
        return result.stdout

    def test_fresh_and_already_installed(self):
        self.install()
        before = self.calls.read_text()
        self.assertEqual(before.splitlines(), [
            f'agent install --server {SERVER} --ca-file {self.work}/enroll-ca.crt --token-stdin',
            'daemon-reload', 'enable alinksec-agent.service', 'start alinksec-agent.service',
            'is-active alinksec-agent.service'])
        self.assertFalse(self.pending.exists())
        self.install(False)
        self.assertEqual(before, self.calls.read_text())

    def test_retry_legacy_empty_marker_without_config(self):
        self.work.mkdir(mode=0o700)
        self.pending.touch()
        self.bin.write_bytes((self.root / 'alinksec-agent').read_bytes())
        self.bin.chmod(0o755)
        (self.work / 'enroll-ca.crt').write_text('test CA')
        self.install()
        self.assertNotIn('--resume', self.calls.read_text())
        self.assertFalse(self.pending.exists())

    def test_retry_rejected_enrollment_and_changed_inputs(self):
        reject = self.root / 'reject'
        reject.touch()
        self.install(False)
        self.assertTrue(self.pending.exists())
        reject.unlink()
        self.install(False, 'other.example:9443')
        (self.root / 'alinksec-ca.crt').write_text('different')
        self.install(False)
        (self.root / 'alinksec-ca.crt').write_text('test CA')
        self.install()
        calls = self.calls.read_text()
        self.assertEqual(calls.count('agent install'), 2)
        self.assertEqual(calls.count('--resume'), 1)

    def test_retry_service_start_without_enrolling_twice(self):
        for step in ['daemon-reload', 'enable', 'start', 'is-active']:
            failure = self.root / ('fail-' + step)
            failure.touch()
            self.install(False)
            self.assertTrue(self.pending.exists())
            self.assertTrue(self.unit.exists())
            failure.unlink()
        self.install()
        self.assertEqual(self.calls.read_text().count('agent install'), 1)
        self.assertFalse(self.pending.exists())

    def test_foreground_without_systemd(self):
        self.systemd.rmdir()
        self.assertIn('前台', self.install())
        self.assertFalse(self.unit.exists())
        self.assertFalse(self.pending.exists())

    def test_invalid_input_and_architecture_do_not_stage_files(self):
        self.install(False, ticket='')
        self.install(False, ticket='not-a-ticket')
        (self.root / 'architecture').write_text('unsupported')
        self.install(False)
        self.assertFalse(self.work.exists())
        self.assertFalse(self.bin.exists())
        self.assertFalse(self.calls.exists())

    def test_existing_files_are_never_replaced(self):
        self.bin.write_text('other binary')
        self.install(False)
        self.assertEqual(self.bin.read_text(), 'other binary')
        self.assertFalse(self.work.exists())
        self.assertFalse(self.calls.exists())


if __name__ == '__main__':
    unittest.main()
