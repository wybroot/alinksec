import assert from 'node:assert/strict'
import test from 'node:test'
import { setImmediate } from 'node:timers/promises'
import { effectScope, ref } from 'vue'
import { useScapTargets } from '../src/composables/useScapTargets.js'
import { fetchScapTargets } from '../src/api/index.js'

function setup(t) {
  const content = ref(null)
  const scope = effectScope()
  const requests = []
  const storage = Object.getOwnPropertyDescriptor(globalThis, 'localStorage')
  Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: { getItem: () => null } })
  t.after(() => {
    scope.stop()
    if (storage) Object.defineProperty(globalThis, 'localStorage', storage)
    else delete globalThis.localStorage
  })
  t.mock.method(globalThis, 'fetch', url => new Promise(resolve => {
    requests.push({ url, respond: data => resolve(Response.json({ code: 0, data })),
      fail: () => resolve(Response.json({ code: 503, msg: '服务暂不可用' }, { status: 503 })) })
  }))
  const picker = scope.run(() => useScapTargets(content, 10))
  return { content, requests, picker }
}

const host = (package_id, agent_id) => ({ package_id, agent_id, os_type: 1, state: 'ready', applicable: true })

test('REV-026 package switches ignore late responses, including a previous request for the same package', async t => {
  const { picker, content, requests } = setup(t)
  const overview = fetchScapTargets()
  assert.equal(requests[0].url, '/api/baseline/scap/targets')
  requests[0].respond([])
  await overview
  content.value = { id: 'pkg+A', os_type: 1 }
  assert.equal(requests[1].url, '/api/baseline/scap/targets?packageId=pkg%2BA')
  content.value = { id: 'B', os_type: 1 }
  content.value = { id: 'pkg+A', os_type: 1 }
  requests[2].fail()
  await setImmediate()
  assert.equal(picker.loading, true)
  assert.equal(picker.error, '')
  requests[3].respond([host('pkg+A', 'current')])
  await setImmediate()
  picker.ids = ['current']
  requests[1].respond([host('pkg+A', 'old')])
  await setImmediate()
  assert.equal(picker.canSubmit, true)
  assert.deepEqual(picker.options.map(h => h.agent_id), ['current'])
  content.value = null
  assert.deepEqual(picker.ids, [])
  assert.equal(picker.canSubmit, false)
})

test('REV-026 rejects unscoped or mismatched results and prunes stale selections on retry', async t => {
  const { picker, content, requests } = setup(t)
  content.value = { id: 'B', os_type: 1 }
  requests[0].respond([host('A', 'wrong')])
  await setImmediate()
  assert.match(picker.error, /当前内容/)
  assert.deepEqual(picker.options, [])
  const legacy = picker.reload()
  requests[1].respond([{ agent_id: 'unscoped', os_type: 1, state: 'ready' }])
  await legacy
  assert.match(picker.error, /当前内容/)
  const retry = picker.reload()
  requests[2].respond([host('B', 'one'), host('B', 'two')])
  await retry
  picker.ids = ['one', 'two']
  assert.equal(picker.canSubmit, true)
  const refresh = picker.reload()
  assert.equal(picker.canSubmit, false)
  requests[3].respond([host('B', 'one'), { ...host('B', 'two'), applicable: false, state: 'stale' }])
  await refresh
  assert.deepEqual(picker.ids, ['one'])
  assert.equal(picker.removed, 1)
  const recovered = picker.reload()
  assert.equal(picker.canSubmit, false)
  assert.equal(picker.removed, 0)
  requests[4].respond([host('B', 'one'), host('B', 'two')])
  await recovered
  assert.deepEqual(picker.ids, ['one'], 'recovered hosts must not be automatically reselected')
  assert.equal(picker.canSubmit, true)
  const failed = picker.reload()
  requests[5].fail()
  await failed
  assert.equal(picker.error, '服务暂不可用')
  assert.deepEqual(picker.ids, [])
  assert.equal(picker.canSubmit, false)
})
