"""Verify public installation archives without installing a service."""
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tarfile
import tempfile
import time
import unittest
import zipfile

prepare = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'agent/prepare-installers.py'))['prepare']


class AgentInstallersTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.out = self.root / 'public'
        self.ca = self.root / 'ca.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                        '-nodes', '-subj', '/CN=test', '-days', '1', '-addext', 'basicConstraints=critical,CA:TRUE',
                        '-keyout', self.root / 'private.key', '-out', self.ca], check=True, capture_output=True)
        for arch, machine in [('amd64', 62), ('arm64', 183)]:
            (self.root / ('alinksec-agent-linux-' + arch)).write_bytes(
                b'\x7fELF' + bytes(14) + machine.to_bytes(2, 'little') + b'--token-stdin')
        (self.root / 'alinksec-agent-windows-amd64.exe').write_bytes(b'MZ--token-stdin')
        (self.root / 'install.sh').write_text('unexpected script')

    def test_public_files_only(self):
        start = int(time.time())
        prepare(self.root, self.ca, self.out, 'console.example:9443')
        manifest = json.loads((self.out / 'manifest.json').read_text())
        self.assertEqual(set(manifest['packages']), {'linux-amd64', 'linux-arm64', 'windows-amd64'})
        self.assertEqual(len(list(self.out.iterdir())), 5)
        for target, metadata in manifest['packages'].items():
            archive = next(self.out.glob('alinksec-agent-' + target + '.*'))
            self.assertEqual(metadata['sha256'], hashlib.sha256(archive.read_bytes()).hexdigest())
            self.assertEqual(metadata['bytes'], archive.stat().st_size)
            if target.startswith('linux'):
                with tarfile.open(archive) as package:
                    self.assertEqual(set(package.getnames()), {
                        'alinksec-agent', 'architecture', 'alinksec-ca.crt', 'install.sh', 'alinksec-agent.service'})
                    self.assertTrue(all(start <= entry.mtime <= time.time() for entry in package))
                    self.assertIn(b'--token-stdin', package.extractfile('install.sh').read())
            else:
                with zipfile.ZipFile(archive) as package:
                    self.assertEqual(set(package.namelist()), {'alinksec-agent.exe', 'alinksec-ca.crt', 'install.ps1'})

    def test_versioned_packaging(self):
        prepare(self.root, self.ca, self.out, 'console.example:9443', versioned=True)
        manifest = json.loads((self.out / 'manifest.json').read_text())
        self.assertEqual(manifest['layout'], 'sha256')
        for target, metadata in manifest['packages'].items():
            archive = next((self.out / metadata['sha256']).glob('alinksec-agent-' + target + '.*'))
            self.assertFalse((self.out / archive.name).exists())
            self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), metadata['sha256'])

    def test_local_update_requires_matching_linux_builds(self):
        args = (self.root, self.ca, self.out, 'console.example:9443')
        version = '0.0.4+local.1'
        with self.assertRaises(ValueError):
            prepare(*args, agent_version=version)
        with self.assertRaises(ValueError):
            prepare(*args, versioned=True, agent_version="bad version")
        with self.assertRaises(ValueError):
            prepare(self.root, self.ca, self.root / 'unsupported', args[3], True, version)
        for binary in self.root.glob('alinksec-agent-linux-*'):
            binary.write_bytes(binary.read_bytes() + b'update-local --agent-id ' + version.encode())
        prepare(*args, versioned=True, agent_version=version)
        manifest = json.loads((self.out / 'manifest.json').read_text())
        self.assertEqual(manifest['agentVersion'], version)
        for name, pkg in manifest['packages'].items():
            self.assertEqual(pkg.get('localUpdate'), 1 if name.startswith('linux-') else None)

    def test_rejects_mixed_pem_and_unsafe_address(self):
        with self.assertRaises(ValueError):
            prepare(self.root, self.ca, self.out, 'console.example:9443;echo')
        self.ca.write_bytes(self.ca.read_bytes() + (self.root / 'private.key').read_bytes())
        with self.assertRaises(ValueError):
            prepare(self.root, self.ca, self.out, 'console.example:9443')
        self.assertFalse(self.out.exists())


if __name__ == '__main__':
    unittest.main()
