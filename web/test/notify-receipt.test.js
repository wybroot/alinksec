import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

import {
  testNotifyChannel,
  fetchNotifyDeliveries,
  retryNotifyDelivery,
} from '../src/api/index.js'

const webRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')

test('System.vue loads deliveries only on notify tab switch and exposes provider & receipt controls', () => {
  const sys = readFileSync(resolve(webRoot, 'src/views/System.vue'), 'utf8')
  const onMountedBlock = sys.slice(sys.indexOf('onMounted('))
  assert.equal(onMountedBlock.includes('loadDeliveries'), false)
  assert.equal(sys.includes('onTabChange'), true)
  assert.equal(sys.includes('recipientConfirmed'), true)
  assert.equal(sys.includes('fetchNotifyDeliveries'), true)
  assert.equal(sys.includes('retryNotifyDelivery'), true)
})

test('notify delivery and test-send API helpers build expected requests and params', async () => {
  const oldFetch = globalThis.fetch
  const oldStorage = globalThis.localStorage
  globalThis.localStorage = { getItem: () => null }
  const calls = []

  globalThis.fetch = async (path, options = {}) => {
    calls.push({ path, method: options.method || 'GET', body: options.body ? JSON.parse(options.body) : null })
    return { ok: true, status: 200, json: async () => ({ code: 0, data: { list: [], total: 0 } }) }
  }

  try {
    await testNotifyChannel(5, { recipientConfirmed: true, recipient: 'ops-group' })
    await fetchNotifyDeliveries({ channelId: 5, status: 'exhausted', page: 2, size: 20 })
    await retryNotifyDelivery(99)

    assert.equal(calls[0].path, '/api/notify/channels/5/test')
    assert.equal(calls[0].method, 'POST')
    assert.deepEqual(calls[0].body, { recipientConfirmed: true, recipient: 'ops-group' })

    assert.equal(calls[1].path, '/api/notify/deliveries?page=2&size=20&channelId=5&status=exhausted')
    assert.equal(calls[1].method, 'GET')

    assert.equal(calls[2].path, '/api/notify/deliveries/99/retry')
    assert.equal(calls[2].method, 'POST')
  } finally {
    globalThis.fetch = oldFetch
    globalThis.localStorage = oldStorage
  }
})
