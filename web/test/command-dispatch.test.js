import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

import { fetchOpsDispatchStatus } from '../src/api/index.js'

const webRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')

test('PlatformHealthPanel.vue renders command dispatch scheduler section and error/empty states', () => {
  const panel = readFileSync(resolve(webRoot, 'src/components/PlatformHealthPanel.vue'), 'utf8')
  assert.equal(panel.includes('指令分批调度与节流'), true)
  assert.equal(panel.includes('fetchOpsDispatchStatus'), true)
  assert.equal(panel.includes('dispatchError'), true)
  assert.equal(panel.includes('暂无多主机分批下发记录'), true)
})

test('fetchOpsDispatchStatus calls /api/ops/health/dispatch', async () => {
  const oldFetch = globalThis.fetch
  const oldStorage = globalThis.localStorage
  globalThis.localStorage = { getItem: () => null }
  const calls = []

  globalThis.fetch = async (path, options = {}) => {
    calls.push({ path, method: options.method || 'GET' })
    return {
      ok: true,
      status: 200,
      json: async () => ({
        code: 0,
        data: { config: { batchSize: 200 }, queue: { pendingReady: 0 }, rateLimiter: {}, recentBatches: [] }
      })
    }
  }

  try {
    const data = await fetchOpsDispatchStatus()
    assert.equal(calls.length, 1)
    assert.equal(calls[0].path, '/api/ops/health/dispatch')
    assert.equal(calls[0].method, 'GET')
    assert.equal(data.config.batchSize, 200)
  } finally {
    globalThis.fetch = oldFetch
    globalThis.localStorage = oldStorage
  }
})
