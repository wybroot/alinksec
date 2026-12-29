import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { installPackage, localUpdatePackage, platforms } from '../src/utils/agentInstaller.js'

const origin = 'https://console.example:8443'
const pkg = { sha256: 'a'.repeat(64), bytes: 12345 }
const manifest = { server: 'example.test:9443', packages: Object.fromEntries(Object.keys(platforms).map(k => [k, pkg])) }

const ticket = 'INSTALL-' + 'A'.repeat(40)
test('only verified artifacts and short-lived tickets enter installation commands', () => {
  for (const target of Object.keys(platforms)) {
    const { command, url } = installPackage(manifest, target, origin, ticket)
    assert.ok(url.includes(target))
    assert.ok(command.includes(ticket))
    assert.ok(command.includes('example.test:9443'))
    assert.ok(command.includes(pkg.sha256))
    assert.ok(!command.includes('--token '))
    assert.equal(installPackage(manifest, target, origin, 'ENROLL-ABCDE-full-secret').command, undefined)
    if (target.startsWith('linux')) {
      assert.equal(spawnSync('bash', ['-n', '-c', command]).status, 0)
      assert.ok(command.indexOf('sha256sum') < command.indexOf('tar -xzf'))
      const result = spawnSync('bash', ['-c', 'curl(){ echo tampered > agent.tgz; }; tar(){ echo unpacked; }; ' + command], { encoding: 'utf8' })
      assert.notEqual(result.status, 0)
      assert.ok(!result.stdout.includes('unpacked'))
    } else {
      assert.ok(command.indexOf('Get-FileHash') < command.indexOf('Expand-Archive'))
    }
  }
})

test('reject missing packages, untrusted addresses, and malformed digests', () => {
  const target = 'linux-amd64'
  for (const server of ['example:0','example:99999',"example';id;':9443",'example:9443\n']) {
    assert.equal(installPackage({ ...manifest, server }, target, origin), null)
  }
  assert.equal(installPackage(null, target, origin), null)
  assert.equal(installPackage(manifest, '../test', origin), null)
  assert.equal(installPackage(manifest, target, 'http://console.example'), null)
  assert.equal(installPackage(manifest, target, origin + "';id"), null)
  assert.equal(installPackage({ ...manifest, packages: { [target]: { ...pkg, sha256: 'bad' } } }, target, origin), null)
})

test('versioned and legacy commands pin their own archive path and checksum', () => {
  const target = 'linux-amd64'
  const file = 'alinksec-agent-linux-amd64.tar.gz'
  assert.equal(installPackage(manifest, target, origin).url, origin + '/agent-install/' + file)
  const path = origin + '/agent-install/' + pkg.sha256 + '/' + file
  const result = installPackage({ ...manifest, layout: 'sha256' }, target, origin, ticket)
  assert.equal(result.url, path)
  assert.ok(result.command.includes(path))
  assert.equal(installPackage({ ...manifest, layout: '../other' }, target, origin), null)
})

test('local updates require an explicit Linux capability, a pinned archive and safe identity', () => {
  const target = 'linux-amd64'
  const current = '0.0.4'
  const agent = 'agent-test_42'
  const update = { ...manifest, layout: 'sha256', agentVersion: '0.0.4+local.1',
    packages: Object.fromEntries(Object.keys(platforms).map(k => [k, { ...pkg, localUpdate: 1 }])) }
  const result = localUpdatePackage(update, target, origin, agent, current)
  assert.equal(spawnSync('bash', ['-n', '-c', result.command]).status, 0)
  assert.ok(result.command.includes('/' + pkg.sha256 + '/'))
  assert.match(result.command, /sha256sum .*tar -xzf .*update-local --agent-id 'agent-test_42' --from '0.0.4' --to '0.0.4[+]local.1'/)
  assert.doesNotMatch(result.command, /INSTALL-|ENROLL-|install[.]sh|token/)
  for (const bad of [manifest, { ...update, packages: manifest.packages }, { ...update, layout: undefined }]) {
    assert.equal(localUpdatePackage(bad, target, origin, agent, current), null)
  }
  for (const bad of ['', 'v'.repeat(65), "x';exit", 'a b', 'a\nb']) {
    assert.equal(localUpdatePackage(update, target, origin, bad, current), null)
    assert.equal(localUpdatePackage(update, target, origin, agent, bad), null)
    assert.equal(localUpdatePackage({ ...update, agentVersion: bad }, target, origin, agent, current), null)
  }
  assert.equal(localUpdatePackage(update, 'windows-amd64', origin, agent, current), null)
  assert.equal(localUpdatePackage(update, target, 'http://console.example', agent, current), null)
})
