import test from 'node:test'
import assert from 'node:assert/strict'
import { scanBudgetLabel, reviewEvidence } from '../src/utils/scanReview.js'
import { fetchVirus } from '../src/api/index.js'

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
