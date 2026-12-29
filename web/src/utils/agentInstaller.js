export const platforms = {
  'linux-amd64': 'Linux x86_64',
  'linux-arm64': 'Linux ARM64',
  'windows-amd64': 'Windows x64',
}

export function installPackage(manifest, target, origin, ticket = '') {
  const pkg = manifest?.packages?.[target]
  const server = manifest?.server
  const endpoint = /^([a-zA-Z0-9][a-zA-Z0-9.-]*|\[[a-fA-F0-9:]+\]):([0-9]{1,5})$/
  const port = endpoint.exec(server)?.[2]
  if (!Object.hasOwn(platforms, target) || !port || Number(port) < 1 || Number(port) > 65535 ||
      !/^https:\/\/([a-zA-Z0-9][a-zA-Z0-9.-]*|\[[a-fA-F0-9:]+\])(:\d{1,5})?$/.test(origin) ||
      !/^[a-f0-9]{64}$/.test(pkg?.sha256) || !Number.isSafeInteger(pkg?.bytes) || pkg.bytes <= 0) return null

  const windows = target === 'windows-amd64'
  const file = 'alinksec-agent-' + target + (windows ? '.zip' : '.tar.gz')
  if (manifest.layout !== undefined && manifest.layout !== 'sha256') return null
  const url = origin + '/agent-install/' + (manifest.layout === 'sha256' ? pkg.sha256 + '/' : '') + file
  if (!/^INSTALL-[A-Z2-9]{40}$/.test(ticket)) return { url, sha256: pkg.sha256, size: (pkg.bytes / 1048576).toFixed(1) }
  // A private CA may not yet be trusted on this host. Pin the whole archive to
  // the digest from the authenticated console before unpacking or running it.
  const command = windows ? [
    '& {', "$ErrorActionPreference='Stop';",
    '$d=New-Item -Type Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid()));',
    'try {', "$f=Join-Path $d.FullName 'agent.zip';",
    `curl.exe -q -kfSs --max-time 180 -o $f '${url}';`,
    `if ($LASTEXITCODE -ne 0 -or (Get-FileHash $f -Algorithm SHA256).Hash -ne '${pkg.sha256}') { throw 'Download or SHA256 check failed' };`,
    'Expand-Archive -LiteralPath $f -DestinationPath $d.FullName;',
    `& (Join-Path $d.FullName 'install.ps1') -Server '${server}' -Ticket '${ticket}'`,
    '} finally { Remove-Item -LiteralPath $d.FullName -Recurse -Force } }',
  ].join(' ') : [
    '(set -eu; umask 077; d=$(mktemp -d);', 'trap \'rm -rf -- "$d"\' EXIT; cd "$d";',
    `curl -q -kfSs --max-time 180 -o agent.tgz '${url}';`,
    `echo '${pkg.sha256}  agent.tgz' | sha256sum -c -;`,
    `tar -xzf agent.tgz; printf '%s\\n' '${ticket}' | bash ./install.sh '${server}')`,
  ].join(' ')
  return { command, url, sha256: pkg.sha256, size: (pkg.bytes / 1048576).toFixed(1) }
}

export function localUpdatePackage(manifest, target, origin, agentId, current) {
  const pkg = installPackage(manifest, target, origin)
  const version = manifest?.agentVersion
  const safe = value => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9.+_-]{0,31}$/.test(value)
  if (!pkg || !target.startsWith('linux-') || manifest.layout !== 'sha256' ||
      manifest.packages[target].localUpdate !== 1 || !safe(version) || !safe(current) ||
      typeof agentId !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/.test(agentId)) return null
  const command = [
    '(set -eu; umask 077; d=$(mktemp -d);', 'trap \'rm -rf -- "$d"\' EXIT; cd "$d";',
    `curl -q -kfSs --max-time 180 -o agent.tgz '${pkg.url}';`,
    `echo '${pkg.sha256}  agent.tgz' | sha256sum -c -;`,
    'tar -xzf agent.tgz;',
    `./alinksec-agent update-local --agent-id '${agentId}' --from '${current}' --to '${version}')`,
  ].join(' ')
  return { ...pkg, version, command }
}
