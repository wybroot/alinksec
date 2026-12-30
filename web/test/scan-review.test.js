import test from 'node:test'
import assert from 'node:assert/strict'
import { scanBudgetLabel, reviewEvidence, evidenceWarnings } from '../src/utils/scanReview.js'
import { fetchVirus, fetchSignatureHosts } from '../src/api/index.js'

test('task budget uses the recorded limits, leaving legacy values unknown', () => {
  for (const raw of ['wrong', null, [], { max_files: -1 }]) assert.match(scanBudgetLabel(raw), /未记录/)
  assert.equal(scanBudgetLabel('{"time_limit_sec":9,"max_files":2300,"max_total_bytes":1048576}'),
    '每台主机上限 · 9 秒 / 2,300 个文件 / 1.0 MiB')
})

test('host evidence filters retain late completion and unknown states', () => {
  const rows = [
    { agent_id: 'node-1', state: 'complete' }, { agent_id: 'node-2', state: 'complete', late: 1 },
    { agent_id: 'node-3', state: 'unknown' }, { agent_id: 'other', state: 'pending' },
  ]
  assert.deepEqual(reviewEvidence(rows, ' NODE ', true), rows.slice(1, 3))
  assert.deepEqual(reviewEvidence(rows, '', false), rows)
})

test('filtered findings reject unrelated hosts and preserve the task identifier', async t => {
  const storage = globalThis.localStorage
  const fetch = globalThis.fetch
  t.after(() => { globalThis.localStorage = storage; globalThis.fetch = fetch })
  globalThis.localStorage = { getItem: () => null }
  globalThis.fetch = async path => {
    const data = path.includes('/findings?') ? { list: [{ agent_id: 'node A', task_id: 55 }] } : []
    return { ok: true, status: 200, json: async () => ({ code: 0, data }) }
  }
  await assert.rejects(fetchVirus('', { agentId: 'other' }), /主机不一致/)
  assert.equal((await fetchVirus('', { agentId: 'node A' })).findings[0].taskId, 55)
})

test('signature distribution checks scope, version and pagination before displaying rows', async t => {
  const storage = globalThis.localStorage
  const fetch = globalThis.fetch
  t.after(() => { globalThis.localStorage = storage; globalThis.fetch = fetch })
  globalThis.localStorage = { getItem: () => null }
  const row = { agent_id: 'one', virus_db_version: 'old', sync_state: 'different' }
  const data = { list: [row], total: 1, version: 'new', usable: true }
  globalThis.fetch = async path => {
    assert.equal(new URL(path, 'http://localhost').searchParams.get('keyword'), 'A %&+')
    return Response.json({ code: 0, data })
  }
  const query = state => fetchSignatureHosts(state, 'A %&+', 1, 20)
  assert.deepEqual(await query('attention'), data)
  await assert.rejects(query('missing'), /不一致/)
  row.sync_state = 'synced'
  await assert.rejects(query('all'), /不一致/)
  row.virus_db_version = 'new'
  assert.deepEqual(await query('synced'), data)
  data.total = 2
  await assert.rejects(query('all'), /不一致/)
  data.list.push(row)
  await assert.rejects(query('all'), /不一致/)
  data.list = [{ agent_id: 'other', sync_state: 'offline' }]
  data.total = 1
  data.usable = false
  assert.deepEqual(await query('offline'), data)
})

test('a completed scan still exposes skipped files and missing or inconsistent evidence', () => {
  assert.deepEqual(evidenceWarnings({ state: 'pending' }), [])
  assert.deepEqual(evidenceWarnings({ state: 'complete' }), ['未收到扫描明细'])
  assert.deepEqual(evidenceWarnings({ state: 'complete', evidence: { files_skipped: 0, issues: [] } }), [])
  assert.deepEqual(evidenceWarnings({ state: 'complete', expected_engine_version: 'v1',
    evidence: { files_skipped: 3, db_version: 'v2', issues: [{ code: 'archive_not_expanded' }] } }),
  ['有跳过文件', '有覆盖限制', '执行版本不一致'])
})
