#!/usr/bin/env python3
"""Extract the pinned official SCC distribution without a system installation.

SCC is developed by NIWC Atlantic. Preserve Documentation and its license
notices when distributing a runtime. No bundled benchmark is enabled here.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tarfile
import urllib.request
import zipfile

VERSION = '5.16'
# Official dl.dod.cyber.mil SCC 5.16 bundles, verified 2026-12-01:
ASSETS = {
    ('Linux', 'x86_64'): ('linux_x86_64',
        '2df3a8215086b217948710a879f28e7efe136f539106ab0e0173d7be2d43b7b3',
        'scc-5.16_linux_x86_64.tar.gz', 'e3547246b176ce4b1e0ffc35761ce2d57ad8617c0696bb24a6970cea1b4d23d3',
        'a6cb9c74a3cc97ca195eda2eef7ce8e7e4809cb31e7670323658e10a47d65524'),
    ('Linux', 'aarch64'): ('linux_aarch64',
        '560981d320bee78d4808e2138135e87457d8a7972146065dbd71a9998f6c3189',
        'scc-5.16_linux_aarch64.tar.gz', '884a2bae14b636d30af20b3203c77b7744487f0e1bce071babfa325ebeb4e1a8',
        '9cec079860e9a26c91931a7229b1884a02ca8901e1db6e53c0a927f6645f6a47'),
    ('Windows', 'AMD64'): ('Windows',
        '5574693e560121b7b668f4952d9d349f020dfa9c0cf8584bad7b44c87601f84f',
        'scc-5.16_Windows.zip', '0857c5e3a6367b4e402896eb181ea415e0cc400c40edc71946b7cf5b477cc181',
        '0e3c95f6da4c4a61153a23ca586af0f9d289d49f88fe69e34d167164286f0b1a'),
}

def checked(data, expected):
    if hashlib.sha256(data).hexdigest() != expected:
        raise RuntimeError('Official SCC SHA256 mismatch')
    return data

def main():
    asset, digest, inner_name, inner_digest, binary_digest = ASSETS[(platform.system(), platform.machine())]
    root = Path(sys.argv[1]).resolve()
    root.mkdir(parents=True, exist_ok=True)
    name = f'scc-{VERSION}_{asset}_bundle.zip'
    archive = root/name
    url = f'https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/{name}'
    if not archive.exists():
        temporary = archive.with_suffix('.part')
        with urllib.request.urlopen(url, timeout=120) as response, temporary.open('wb') as out:
            size = 0
            while block := response.read(1 << 20):
                size += len(block)
                if size > 256 << 20:
                    raise RuntimeError('SCC download exceeds 256 MiB')
                out.write(block)
        temporary.replace(archive)
    checksum = hashlib.sha256()
    with archive.open('rb') as stream:
        while block := stream.read(1 << 20):
            checksum.update(block)
    if checksum.hexdigest() != digest:
        raise RuntimeError('Official SCC bundle SHA256 mismatch')
    with zipfile.ZipFile(archive) as z:
        entries = [e for e in z.infolist() if Path(e.filename).name == inner_name]
        if len(entries) != 1 or entries[0].file_size > 256 << 20:
            raise RuntimeError('Missing bounded native SCC runtime')
        inner = checked(z.read(entries[0]), inner_digest)
    extracted = root/'extracted'
    extracted.mkdir(exist_ok=True)
    if inner_name.endswith('.zip'):
        with zipfile.ZipFile(io.BytesIO(inner)) as z:
            for item in z.infolist():
                if not (extracted/item.filename).resolve().is_relative_to(extracted):
                    raise RuntimeError('Unsafe native SCC archive path')
            z.extractall(extracted)
        binaries = list(extracted.rglob('cscc.exe'))
    else:
        with tarfile.open(fileobj=io.BytesIO(inner), mode='r:gz') as t:
            t.extractall(extracted, filter='data')
        binaries = list(extracted.rglob('cscc'))
    if len(binaries) != 1:
        raise RuntimeError('Expected exactly one SCC CLI')
    binary = binaries[0]
    checked(binary.read_bytes(), binary_digest)
    # The manifest pins every runtime byte, including modules and schemas, not
    # just the launcher. Bundled benchmarks are excluded from task workspaces.
    runtime = binary.parent
    files = []
    total = 0
    for path in sorted(runtime.rglob('*')):
        relative = path.relative_to(runtime).as_posix()
        if relative.startswith('Resources/Content/') or relative in ['Resources/Content','alinksec-runtime.json']:
            continue
        if path.is_symlink():
            raise RuntimeError('Native runtime contains a symbolic link')
        if not path.is_file():
            continue
        size = path.stat().st_size
        total += size
        if size > 128 << 20 or total > 512 << 20 or len(files) >= 4096:
            raise RuntimeError('Native runtime exceeds packaging limits')
        files.append(dict(path=relative, size=size, sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                          executable=bool(path.stat().st_mode & 0o111)))
    machine = {'x86_64':'amd64','aarch64':'arm64','AMD64':'amd64'}[platform.machine()]
    manifest = dict(schemaVersion=1, engine='SCC', version=VERSION,
                    platform=platform.system().lower()+'-'+machine,
                    executable=binary.name, files=files)
    manifest_bytes = (json.dumps(manifest, ensure_ascii=True, separators=(',',':'))+'\n').encode('utf-8')
    (runtime/'alinksec-runtime.json').write_bytes(manifest_bytes)
    (root/'runtime-manifest.json').write_bytes(manifest_bytes)
    (root/'options-template.xml').write_bytes((runtime/'options.xml').read_bytes())
    runtime_digest = hashlib.sha256(manifest_bytes).hexdigest()
    # Running help/version uses the complete native runtime; it does not scan.
    command = [str(binary), '--version']
    if platform.system() == 'Linux' and os.geteuid() != 0 and os.getenv('GITHUB_ACTIONS') == 'true':
        command = ['sudo', '-n', *command]
    probe = subprocess.run(command, capture_output=True, text=True, timeout=45, cwd=binary.parent)
    evidence = {'version': VERSION, 'asset': name, 'sha256': digest, 'innerSha256': inner_digest,
                'binarySha256': binary_digest, 'binary': str(binary), 'url': url,
                'runtimeManifestSha256': runtime_digest, 'runtimeFiles': len(files), 'runtimeBytes': total,
                'system': platform.system(), 'machine': platform.machine(),
                'versionExit': probe.returncode, 'versionOutput': probe.stdout[:4096], 'versionError': probe.stderr[:4096]}
    (root/'install.json').write_text(json.dumps(evidence, indent=2)+'\n', encoding='utf-8')
    if probe.returncode or VERSION not in probe.stdout + probe.stderr:
        raise RuntimeError('Native SCC version check failed: '+str(evidence))
    if os.getenv('GITHUB_ENV'):
        with open(os.environ['GITHUB_ENV'], 'a', encoding='utf-8') as env:
            env.write(f'ALINKSEC_SCAP_TEST_BIN={binary}\nALINKSEC_SCAP_TEST_RUNTIME_SHA256={runtime_digest}\n')
    print(json.dumps(evidence))

if __name__ == '__main__':
    main()
