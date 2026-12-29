import assert from 'node:assert/strict'
import { debFixture } from './native-patch-fixture.mjs'
import { execFileSync } from 'node:child_process'
import { randomUUID, X509Certificate } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import tls from 'node:tls'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'

assert.equal(process.env.ALINKSEC_SMOKE_ALLOW_FIXTURES, 'true')
const baseUrl = new URL(process.env.ALINKSEC_SMOKE_BASE_URL)
assert.equal(baseUrl.hostname, '127.0.0.1')
const containerId = process.env.ALINKSEC_SMOKE_CONTAINER_ID
assert.match(containerId, /^[a-f0-9]{64}$/)
const databaseFile = process.env.ALINKSEC_SMOKE_SQLITE_FILE
const dataDir = dirname(databaseFile)
let grpcPort = Number(process.env.ALINKSEC_SMOKE_GRPC_PORT)
assert.ok(Number.isInteger(grpcPort) && grpcPort > 0 && grpcPort < 65536)

async function request(path, { token, body } = {}) {
  const response = await fetch(new URL(path, baseUrl), {
    method: body ? 'POST' : 'GET',
    headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(2000),
  })
  assert.equal(response.status, 200, path)
  const result = await response.json()
  assert.equal(result.code, 0, path)
  return result.data
}

async function ready() {
  for (let attempt = 0; attempt < 90; attempt++) {
    assert.equal(execFileSync('docker', ['inspect', '--format', '{{.State.Running}}', containerId],
      { encoding: 'utf8', timeout: 5000 }).trim(), 'true', 'Server container stopped during startup')
    try {
      return (await request('/api/auth/login', { body: {
        username: 'admin', password: process.env.ALINKSEC_BOOTSTRAP_ADMIN_PASSWORD,
      } })).token
    } catch (error) {
      if (attempt === 89) throw error
      await delay(500)
    }
  }
}

function database(callback) {
  const db = new DatabaseSync(databaseFile)
  try {
    db.exec('PRAGMA busy_timeout = 5000;')
    return callback(db)
  } finally {
    db.close()
  }
}

async function checkTls() {
  const ca = readFileSync(join(dataDir, 'certs/ca.crt'))
  const certificate = new X509Certificate(readFileSync(join(dataDir, 'certs/server.crt')))
  assert.equal(certificate.checkHost('ci.alinksec.test'), 'ci.alinksec.test')
  assert.equal(certificate.checkIP('127.0.0.1'), '127.0.0.1')
  assert.ok(certificate.verify(new X509Certificate(ca).publicKey))
  assert.equal(existsSync(join(dataDir, 'web-tls/ca.key')), false)
  assert.equal(existsSync(join(dataDir, 'web-tls/ca.crt')), false)
  assert.equal(new X509Certificate(readFileSync(join(dataDir, 'web-tls/server.crt'))).fingerprint256,
    certificate.fingerprint256)
  const handshake = () => new Promise((resolve, reject) => {
    const socket = tls.connect({ host: '127.0.0.1', port: grpcPort, ca,
      servername: 'ci.alinksec.test', ALPNProtocols: ['h2'] })
    socket.setTimeout(5000, () => socket.destroy(new Error('gRPC TLS handshake timed out')))
    socket.once('error', reject)
    socket.once('secureConnect', () => {
      try {
        assert.equal(socket.authorized, true)
        assert.equal(socket.alpnProtocol, 'h2')
        assert.equal(socket.getPeerCertificate().fingerprint256, certificate.fingerprint256)
        socket.end()
        resolve()
      } catch (error) {
        socket.destroy()
        reject(error)
      }
    })
  })
  for (let attempt = 0; attempt < 60; attempt++) {
    try {
      await handshake()
      return certificate.fingerprint256
    } catch (error) {
      if (attempt === 59 || !['ECONNREFUSED', 'ECONNRESET'].includes(error.code)) throw error
      await delay(500)
    }
  }
}

const token = await ready()
await request('/api/health')
const fingerprint = await checkTls()
console.log('ok - server image boots with SQLite and a CA-verified gRPC TLS endpoint')
execFileSync(process.execPath, ['--test', '--test-concurrency=1',
  fileURLToPath(new URL('./api-smoke.test.mjs', import.meta.url))], { stdio: 'inherit', timeout: 90_000 })

const patchForm = new FormData()
patchForm.set('file', new Blob([debFixture('image-patch-fixture', '2:2.0~rc1-3ubuntu1', 'amd64')]), 'fixture.deb')
for (const [field, value] of Object.entries({ osType: '1', pkgName: 'image-patch-fixture', targetVersion: '2:2.0~rc1-3ubuntu1', repoType: 'deb', distroId: 'ubuntu', distroVersion: '24.04', architecture: 'amd64' })) patchForm.set(field,value)
const patchResponse = await fetch(new URL('/api/fix/patches',baseUrl), { method:'POST', headers:{Authorization:`Bearer ${token}`}, body:patchForm, signal:AbortSignal.timeout(15000) })
assert.equal(patchResponse.status,200); const patchResult = await patchResponse.json(); assert.equal(patchResult.code,0,patchResult.msg)
const imagePatch = patchResult.data
assert.equal(imagePatch.metadata_status,'validated'); assert.equal(imagePatch.version_identity,'2:2.0~rc1-3ubuntu1')
assert.equal(JSON.parse(imagePatch.metadata).architecture,'amd64')
console.log('ok - production root server image reads actual native DEB headers through a restricted non-root parser')
const agentId = `ci-image-${randomUUID()}`
const migrations = database(db => {
  db.prepare(`INSERT INTO t_agent(agent_id, hostname, os_type, status, isolation_status,
    distro_id,distro_version,software_inventory_source,software_collection_status,software_succeeded_at,package_repair_contract)
    VALUES (?, 'image-persistent-host', 1, 2, 2,'ubuntu','24.04','dpkg','complete',CURRENT_TIMESTAMP,1)`).run(agentId)
  db.prepare(`INSERT INTO t_asset_software(agent_id, name, version,source,architecture)
    VALUES (?, 'image-persistent-software', '1.0','dpkg','all')`).run(agentId)
  return db.prepare('SELECT version, checksum, applied_at FROM t_schema_migration ORDER BY version').all()
})
assert.deepEqual(migrations.map(migration => migration.version), ['001', '002', '003', '004', '005', '006', '007', '008', '009', '010', '011', '012', '013', '014', '015', '016', '017', '018', '019', '020', '021', '022', '023', '024', '025', '026', '027', '028', '029', '030', '031', '032', '033', '034', '035', '036', '037', '038', '039', '040', '041', '042', '043', '044', '045', '046', '047', '048', '049', '050'])
execFileSync('docker', ['restart', '--timeout', '15', containerId], { timeout: 30_000, stdio: 'pipe' })
// Docker may allocate new ephemeral host ports when the same container restarts.
const ports = JSON.parse(execFileSync('docker', ['inspect', '--format',
  '{{json .NetworkSettings.Ports}}', containerId], { encoding: 'utf8', timeout: 5000 }))
for (const port of ['8080/tcp', '9443/tcp']) {
  assert.equal(ports[port][0].HostIp, '127.0.0.1')
}
baseUrl.port = ports['8080/tcp'][0].HostPort
grpcPort = Number(ports['9443/tcp'][0].HostPort)
await ready()
await request('/api/health')
const host = await request(`/api/hosts/${agentId}`, { token })
assert.equal(host.hostname, 'image-persistent-host')
assert.equal(host.status, 2)
assert.equal(host.isolation_status, 2)
assert.equal(host.software_collection_status, 'complete')
assert.equal(host.distro_id, 'ubuntu')
assert.equal(host.distro_version, '24.04')
assert.equal(host.software_inventory_source, 'dpkg')
  assert.equal(host.package_repair_contract, 1)
assert.ok(host.software_succeeded_at)
const software = await request(`/api/hosts/${agentId}/software`, { token })
assert.equal(software.length, 1)
assert.equal(software[0].name, 'image-persistent-software')
assert.equal(software[0].source, 'dpkg')
assert.equal(software[0].architecture, 'all')
assert.deepEqual(database(db => db.prepare(
  'SELECT version, checksum, applied_at FROM t_schema_migration ORDER BY version').all()), migrations)
assert.equal(await checkTls(), fingerprint)
const storedPatch = database(db => db.prepare('SELECT filename,sha256,metadata_status,target_version FROM t_patch_package WHERE id=?').get(imagePatch.id))
assert.deepEqual({ ...storedPatch }, { filename:imagePatch.filename,sha256:imagePatch.sha256,metadata_status:'validated',target_version:'2:2.0~rc1-3ubuntu1' })
console.log('ok - container restart preserves assets, isolation, JWT, certificates and migration history')
