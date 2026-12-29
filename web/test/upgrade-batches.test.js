import test from 'node:test'
import assert from 'node:assert/strict'
import { hostPlatform, sortDispatchHosts, parseDispatchIds, resolveDispatchHosts } from '../src/utils/upgradeBatches.js'

const pkg = { platform: 'linux-amd64', version: '0.0.5' }
const online = { agentId: 'a-on', osType: 1, arch: 'x86_64', connectionStatus: 'online', upgradeContract: 1 }
const offline = { ...online, agentId: 'a-off', connectionStatus: 'offline' }
const windows = { ...online, agentId: 'a-win', osType: 2 }

test('sortDispatchHosts prioritizes eligible online hosts within one page, without guessing unknown platforms', () => {
  const unknown = { ...online, agentId: 'unknown', osType: 0, os: 'Ubuntu' }
  assert.equal(hostPlatform(unknown), '')
  const hosts = [windows, offline, online, unknown]
  assert.deepEqual(sortDispatchHosts(hosts, pkg), [online, offline, windows, unknown])
  assert.equal(hosts[0], windows)
})

test('pasted upgrade targets require exact matches and preserve first occurrence order', async () => {
  const ids = parseDispatchIds(' a-on，a-off, a-on\na-off ')
  assert.deepEqual(ids, ['a-on', 'a-off'])
  assert.deepEqual(parseDispatchIds(' \n , '), [])
  const search = async () => ({ list: [windows, offline, online] })
  assert.deepEqual(await resolveDispatchHosts(ids, pkg, search), [online, offline])
  await assert.rejects(resolveDispatchHosts(['a-on', 'a-', 'a-win'], pkg, search), /未精确匹配.*平台不匹配/)
  await assert.rejects(resolveDispatchHosts(ids, pkg, async id => {
    if (id === 'a-off') throw new Error('读取失败')
    return search()
  }), /读取失败/)
})
