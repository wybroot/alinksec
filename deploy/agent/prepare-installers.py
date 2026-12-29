"""Package trusted local Agent builds and a public CA into a new web directory."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import ssl
import tarfile
import time
import zipfile

HERE = Path(__file__).resolve().parent


def prepare(binaries, ca, output, server, versioned=False, agent_version=None):
    host, _, port = server.rpartition(':')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]*|\[[0-9a-fA-F:]+\]', host) or not (
            re.fullmatch('[0-9]{1,5}', port) and 1 <= int(port) <= 65535):
        raise ValueError('Expected gRPC host:port')
    pem = ca.read_text('ascii').strip()
    if not re.fullmatch(r'-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----', pem):
        raise ValueError('Expected exactly one public CA certificate')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata=pem)
    if context.cert_store_stats()['x509_ca'] != 1:
        raise ValueError('Not a CA certificate')
    ca = ssl.DER_cert_to_PEM_cert(ssl.PEM_cert_to_DER_cert(pem)).encode('ascii')
    manifest = {'server': server, 'caSha256': hashlib.sha256(ca).hexdigest(), 'packages': {}}
    if versioned:
        manifest["layout"] = "sha256"
    if agent_version is not None:
        if not versioned or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9.+_-]{0,31}', agent_version):
            raise ValueError('Expected --versioned and a safe Agent version')
        manifest['agentVersion'] = agent_version
    output.mkdir(parents=True, exist_ok=False)
    (output / 'alinksec-ca.crt').write_bytes(ca)
    packaged_at = int(time.time())
    for target in ('linux-amd64', 'linux-arm64', 'windows-amd64'):
        windows = target.startswith('windows')
        binary = 'alinksec-agent-' + target + ('.exe' if windows else '')
        build = binaries / binary
        if build.is_symlink() or not build.is_file():
            raise ValueError('Missing trusted build ' + binary)
        data = build.read_bytes()
        if b'--token-stdin' not in data or not data.startswith(b'MZ' if windows else b'\x7fELF'):
            raise ValueError('Expected an Agent supporting --token-stdin: ' + binary)
        archive = output / ('alinksec-agent-' + target + ('.zip' if windows else '.tar.gz'))
        if windows:
            with zipfile.ZipFile(archive, 'x', zipfile.ZIP_DEFLATED) as package:
                package.writestr('alinksec-agent.exe', data)
                package.writestr('alinksec-ca.crt', ca)
                package.writestr('install.ps1', (HERE / 'install.ps1').read_bytes())
        else:
            arch = 'x86_64' if target.endswith('amd64') else 'aarch64'
            if data[18:20] != (b'\x3e\0' if arch == 'x86_64' else b'\xb7\0'):
                raise ValueError('Incorrect architecture: ' + binary)
            files = {'alinksec-agent': data, 'alinksec-ca.crt': ca, 'architecture': arch.encode(),
                     'install.sh': (HERE / 'install.sh').read_bytes(),
                     'alinksec-agent.service': (HERE / 'alinksec-agent.service').read_bytes()}
            with tarfile.open(archive, 'x:gz') as package:
                for name, content in files.items():
                    entry = tarfile.TarInfo(name)
                    entry.mtime = packaged_at
                    entry.size = len(content)
                    entry.mode = 0o755 if name in ('install.sh', 'alinksec-agent') else 0o644
                    package.addfile(entry, io.BytesIO(content))
        manifest['packages'][target] = {'sha256': hashlib.sha256(archive.read_bytes()).hexdigest(),
                                       'bytes': archive.stat().st_size}
        if agent_version is not None and not windows:
            if b'update-local --agent-id' not in data or agent_version.encode('ascii') not in data:
                raise ValueError('Missing local update capability or version in ' + binary)
            manifest['packages'][target]['localUpdate'] = 1
        if versioned:
            directory = output / manifest['packages'][target]['sha256']
            directory.mkdir(exist_ok=True)
            archive.rename(directory / archive.name)
    (output / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binaries', type=Path, required=True)
    parser.add_argument('--ca', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--server', required=True)
    parser.add_argument("--versioned", action="store_true", help="Place each archive under its SHA-256 digest")
    parser.add_argument("--agent-version", help="Enable Linux local update for a versioned compatible Agent build")
    prepare(**vars(parser.parse_args()))
