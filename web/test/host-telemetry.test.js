import test from 'node:test'
import assert from 'node:assert/strict'
import { parseTimestamp, percent, uptime, heartbeatSeries } from '../src/utils/hostTelemetry.js'
import { hasVirusSignatures, importVirusDb } from '../src/api/index.js'

test('SQLite timestamps are UTC, missing telemetry is not zero and gaps remain gaps', () => {
  const now = Date.parse('2026-12-29T08:10:24Z')
  assert.equal(+parseTimestamp('2026-12-29 08:10:24'), now)
  assert.equal(+parseTimestamp('2026-12-29T16:10:24+08:00'), now)
  assert.equal(parseTimestamp('unknown'), null)
  for (const v of [null, undefined, NaN, Infinity, -1, 101]) assert.equal(percent(v), '—')
  assert.equal(percent(0), '0%')
  assert.equal(uptime(90000), '1 天 1 小时')
  const points = heartbeatSeries([
    { sampled_at: now - 3600000, cpu_percent: 1 },
    { sampled_at: now - 120000, cpu_percent: 0 },
    { sampled_at: now, mem_percent: 35.7 },
  ], now)
  assert.equal(points.labels.length, 60)
  assert.deepEqual(points.cpu.filter(Number.isFinite), [0])
  assert.deepEqual(points.mem.slice(-3), [null, null, 35.7])
})

test('empty published version cannot scan and TXT append uses a distinct request', async () => {
  assert.equal(hasVirusSignatures(), false)
  assert.equal(hasVirusSignatures({ db_version: 'clear', hash_count: 0 }), false)
  assert.equal(hasVirusSignatures({ db_version: 'rules', rule_count: 2 }), true)
  const fetch = globalThis.fetch, storage = globalThis.localStorage
  const urls = []
  globalThis.localStorage = { getItem: () => null }
  globalThis.fetch = async url => {
    urls.push(url)
    return { ok: true, json: async () => ({ code: 0, data: { changed: false } }) }
  }
  try {
    for (const name of ['hashes.TXT', 'bundle.zip']) await importVirusDb(Object.assign(new Blob(['test']), { name }))
    assert.deepEqual(urls, ['/api/virus/db/import?format=sha256', '/api/virus/db/import'])
  } finally { globalThis.fetch = fetch; globalThis.localStorage = storage }
})

test('join by device name, preserve disconnected adapters and handle unpaired legacy traffic', async () => {
  const { hostInterfaces, recentResources } = await import('../src/utils/hostTelemetry.js')
  const hardware = { interfaces: [{ name: 'unused', up: false }, { name: 'second', mac: '02:00:00:00:00:01' }] }
  const resources = { traffic: { second: { rxRate: 0 }, first: { rxRate: null } } }
  const [second, first, unused] = hostInterfaces(hardware, resources)
  assert.equal(second.mac, hardware.interfaces[1].mac)
  assert.equal(second.traffic.rxRate, 0)
  assert.equal(first.up, undefined)
  assert.equal(unused.up, false)
  assert.equal(hostInterfaces(null, resources).length, 2)
  assert.equal(recentResources(1000, 100000), false)
  assert.equal(recentResources(95000, 100000), true)
  assert.equal(recentResources(131000, 100000), false)
})

test('disk peak compares valid mount snapshots without summing duplicate volumes', async () => {
  const { busiestMount, diskUsage } = await import('../src/utils/hostTelemetry.js')
  const { formatAssetBytes } = await import('../src/utils/asset-collection.js')
  const disks = [{ mount: '/', total_bytes: 200, used_bytes: 100 }, { mount: '/data', total_bytes: 100, used_bytes: 92 }]
  assert.equal(busiestMount(disks).mount, '/data')
  assert.equal(busiestMount([]), null)
  assert.equal(diskUsage({ total_bytes: 100, used_bytes: 0 }), 0)
  for (const used of [null, undefined, -1, NaN, 101]) assert.equal(diskUsage({ total_bytes: 100, used_bytes: used }), null)
  assert.equal(formatAssetBytes(null), '未知')
  assert.equal(formatAssetBytes(0), '0 B')
})

test('newest sample wins within a minute and invalid readings leave gaps', () => {
  const now = Date.parse('2026-12-30T08:10:24Z')
  const points = heartbeatSeries([
    { sampled_at: now, cpu_percent: 0, mem_percent: 103 },
    { sampled_at: now - 2000, cpu_percent: 10, mem_percent: 51 },
  ], now)
  assert.equal(points.cpu.at(-1), 0)
  assert.equal(points.mem.at(-1), null)
})
