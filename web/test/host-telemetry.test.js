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
