import test from 'node:test'
import assert from 'node:assert/strict'
import {
  upgradeOutcomeMeta,
  formatUpgradeDispatchMessage,
  hostPlatformKey,
  sortDispatchHosts,
  mergeDispatchAgentIds,
} from '../src/utils/upgradeBatches.js'

test('hostPlatformKey derives normalized os-arch keys for Linux and Windows hosts', () => {
  assert.equal(hostPlatformKey({ osType: 1, arch: 'x86_64' }), 'linux-amd64')
  assert.equal(hostPlatformKey({ osType: 1, arch: 'aarch64' }), 'linux-arm64')
  assert.equal(hostPlatformKey({ osType: 2, arch: 'amd64' }), 'windows-amd64')
  assert.equal(hostPlatformKey({ os: 'Ubuntu 24.04', arch: 'arm64' }), 'linux-arm64')
  assert.equal(hostPlatformKey({ os: 'Windows Server 2025', arch: 'amd64' }), 'windows-amd64')
  assert.equal(hostPlatformKey({ osType: 1, arch: '—' }), '')
})

test('sortDispatchHosts prioritizes matching-platform online hosts before offline and mismatched hosts', () => {
  const hosts = [
    { agentId: 'a-win', host: 'win-01', osType: 2, arch: 'amd64', connectionStatus: 'online' },
    { agentId: 'a-off', host: 'linux-off', osType: 1, arch: 'amd64', connectionStatus: 'offline' },
    { agentId: 'a-on2', host: 'linux-b', osType: 1, arch: 'x86_64', connectionStatus: 'online' },
    { agentId: 'a-on1', host: 'linux-a', osType: 1, arch: 'amd64', connectionStatus: 'online' },
  ]
  const sorted = sortDispatchHosts(hosts, 'linux-amd64')
  assert.deepEqual(sorted.map((h) => h.agentId), ['a-on1', 'a-on2', 'a-off', 'a-win'])
})

test('mergeDispatchAgentIds deduplicates selected and manual Agent IDs preserving order', () => {
  assert.deepEqual(
    mergeDispatchAgentIds(['agent-1', 'agent-2', ''], 'agent-2, agent-3\nagent-4，agent-1  agent-5'),
    ['agent-1', 'agent-2', 'agent-3', 'agent-4', 'agent-5'],
  )
  assert.deepEqual(mergeDispatchAgentIds([], '  \n , '), [])
})

test('upgradeOutcomeMeta and formatUpgradeDispatchMessage handle known and fallback values', () => {
  assert.equal(upgradeOutcomeMeta('succeeded').type, 'success')
  assert.equal(upgradeOutcomeMeta('unknown_state').label, '状态未知')
  assert.match(formatUpgradeDispatchMessage({ batchId: 'B1', queued: 3, onlineCount: 2, offlineCount: 1 }), /在线 2 台、离线待派发 1 台/)
})
