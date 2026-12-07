import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

import { fetchOpsRetention, triggerOpsRetentionRun } from '../src/api/index.js'

const webRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')

test('PlatformHealthPanel.vue renders retention check, domain table, dry-run/cleanup actions and run history', () => {
  const panel = readFileSync(resolve(webRoot, 'src/components/PlatformHealthPanel.vue'), 'utf8')
  assert.equal(panel.includes('数据保留与归档清理'), true)
  assert.equal(panel.includes("'retention'"), true)
  assert.equal(panel.includes('fetchOpsRetention'), true)
  assert.equal(panel.includes('triggerOpsRetentionRun'), true)
  assert.equal(panel.includes('试算清理 (Dry-Run)'), true)
  assert.equal(panel.includes('retentionError'), true)
  assert.equal(panel.includes('暂无保留域数据'), true)
})

test('retention API helpers build expected requests', async () => {
  const oldFetch = globalThis.fetch
  const oldStorage = globalThis.localStorage
  globalThis.localStorage = { getItem: () => null }
  const calls = []

  globalThis.fetch = async (path, options = {}) => {
    calls.push({ path, method: options.method || 'GET', body: options.body ? JSON.parse(options.body) : null })
    return { ok: true, status: 200, json: async () => ({ code: 0, data: { domains: [], runs: [] } }) }
  }

  try {
    await fetchOpsRetention()
    await triggerOpsRetentionRun({ domain: 'audit_logs', dryRun: true })

    assert.equal(calls.length, 2)
    assert.equal(calls[0].path, '/api/ops/retention')
    assert.equal(calls[0].method, 'GET')

    assert.equal(calls[1].path, '/api/ops/retention/run')
    assert.equal(calls[1].method, 'POST')
    assert.deepEqual(calls[1].body, { domain: 'audit_logs', dryRun: true })
  } finally {
    globalThis.fetch = oldFetch
    globalThis.localStorage = oldStorage
  }
})
